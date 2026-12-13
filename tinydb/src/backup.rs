//! Server-side database snapshots (`db_backup*` / `db_restore`).
//!
//! A snapshot is one SQLite file under `<root>/backups/<db>/<id>.db`, produced
//! with SQLite's online backup API so a running database is copied to a
//! consistent point-in-time image without blocking readers. Each snapshot is
//! written to `<id>.db.partial`, integrity-checked, then renamed into place:
//! a crash mid-copy can never leave a truncated file that looks valid.
//!
//! The module is only compiled with the `backup` feature: without it the server
//! answers those ops with "not supported by this build".

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::Context;
use rusqlite::Connection;
use rusqlite::backup::Backup as SqliteBackup;
use std::os::raw::c_int;
use tinydb_proto_lib::BackupInfo;

use crate::config::BackupConfig;
use crate::paths::TinyPaths;

/// Pages copied per step: small enough that a writer is never starved for
/// long, large enough that small databases finish in one step.
const PAGES_PER_STEP: c_int = 128;
/// Pause between steps while the source is busy (SQLite's own example value).
const STEP_PAUSE: Duration = Duration::from_millis(50);
/// Suffix of a snapshot that is still being written.
const PARTIAL: &str = ".partial";

pub struct BackupStore {
    paths: Arc<TinyPaths>,
    config: Arc<BackupConfig>,
}

impl BackupStore {
    pub fn new(paths: Arc<TinyPaths>, config: Arc<BackupConfig>) -> Self {
        Self { paths, config }
    }

    fn enabled(&self) -> anyhow::Result<()> {
        if !self.config.enabled {
            anyhow::bail!("backups are disabled in config.toml ([backup] enabled = false)");
        }
        Ok(())
    }

    /// Snapshot `src` (the live file of logical database `db`) and return its
    /// metadata. Blocks for the duration of the copy: the caller runs it on a
    /// blocking thread.
    pub fn create(&self, db: &str, src: &Path) -> anyhow::Result<BackupInfo> {
        self.enabled()?;
        let dir = self.paths.backup_dir(db)?;
        std::fs::create_dir_all(&dir).with_context(|| format!("create {}", dir.display()))?;
        // A previous run killed mid-copy leaves `.partial` files behind.
        remove_partials(&dir);

        let id = next_id(&dir);
        let final_path = self.paths.backup_path(db, &id)?;
        let partial = PathBuf::from(format!("{}{PARTIAL}", final_path.display()));

        let result = self.copy(db, src, &partial);
        if let Err(e) = result {
            let _ = std::fs::remove_file(&partial);
            return Err(e);
        }
        publish(&partial, &final_path)?;
        let bytes = std::fs::metadata(&final_path).map(|m| m.len()).unwrap_or(0);
        let info = BackupInfo {
            id: id.clone(),
            db: db.to_string(),
            bytes,
            created_ms: now_ms(),
        };
        self.prune(db);
        Ok(info)
    }

    /// Copy `src` into `dst`, verifying it when configured.
    fn copy(&self, db: &str, src: &Path, dst: &Path) -> anyhow::Result<()> {
        if !src.exists() {
            anyhow::bail!("database '{db}' does not exist");
        }
        let opened = Connection::open_with_flags(src, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY);
        let from = opened.with_context(|| format!("open {}", src.display()))?;
        let mut to = Connection::open(dst).with_context(|| format!("create {}", dst.display()))?;

        let deadline = match self.config.timeout_ms {
            0 => None,
            ms => Some(Instant::now() + Duration::from_millis(ms)),
        };
        {
            let backup = SqliteBackup::new(&from, &mut to).with_context(|| format!("start backup of '{db}'"))?;
            loop {
                if let Some(deadline) = deadline
                    && Instant::now() > deadline
                {
                    anyhow::bail!(
                        "snapshot of '{db}' timed out after {}ms (database too busy)",
                        self.config.timeout_ms
                    );
                }
                match backup.step(PAGES_PER_STEP)? {
                    rusqlite::backup::StepResult::Done => break,
                    // Busy/Locked are transient: back off and retry.
                    _ => std::thread::sleep(STEP_PAUSE),
                }
            }
        }

        if self.config.verify {
            verify_snapshot(&to, db)?;
        }
        // The copy inherits the source's page-1 header, WAL mode included, and
        // with no `-wal` sidecar that is a complete database — leave it alone:
        // switching it to rollback mode would make it unwritable by the
        // read-only pool that applies pragmas on every connection.
        // Durable before publish: the rename must never expose a file whose
        // pages are still in the page cache of a machine that loses power.
        drop(to);
        sync_file(dst)?;
        Ok(())
    }

    /// Snapshots of `db` (or of every database when `None`), newest first.
    pub fn list(&self, db: Option<&str>) -> anyhow::Result<Vec<BackupInfo>> {
        self.enabled()?;
        let mut out = Vec::new();
        match db {
            Some(name) => self.collect(name, &mut out)?,
            None => {
                let dirs = match std::fs::read_dir(&self.paths.backups_dir) {
                    Ok(d) => d,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(out),
                    Err(e) => {
                        return Err(e)
                            .with_context(|| format!("read {}", self.paths.backups_dir.display()));
                    }
                };
                for entry in dirs {
                    let path = entry?.path();
                    if !path.is_dir() {
                        continue;
                    }
                    let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
                        continue;
                    };
                    // Skip directories that are not reachable logical names.
                    if crate::paths::validate_db_name(name).is_ok() {
                        self.collect(name, &mut out)?;
                    }
                }
            }
        }
        // Newest first; ids are time-ordered so they break ties.
        sort_newest_first(&mut out);
        Ok(out)
    }

    fn collect(&self, db: &str, out: &mut Vec<BackupInfo>) -> anyhow::Result<()> {
        let dir = self.paths.backup_dir(db)?;
        let entries = match std::fs::read_dir(&dir) {
            Ok(e) => e,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e).with_context(|| format!("read {}", dir.display())),
        };
        for entry in entries {
            let path = entry?.path();
            if path.extension().and_then(|e| e.to_str()) != Some("db") {
                continue;
            }
            let Some(id) = path.file_stem().and_then(|s| s.to_str()) else {
                continue;
            };
            if crate::paths::validate_backup_id(id).is_err() {
                continue;
            }
            let meta = match std::fs::metadata(&path) {
                Ok(m) => m,
                Err(_) => continue,
            };
            out.push(BackupInfo {
                id: id.to_string(),
                db: db.to_string(),
                bytes: meta.len(),
                created_ms: meta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                    .map(|d| d.as_millis() as u64)
                    .unwrap_or(0),
            });
        }
        Ok(())
    }

    /// Absolute path of one snapshot, for restore.
    pub fn snapshot_path(&self, db: &str, id: &str) -> anyhow::Result<PathBuf> {
        self.enabled()?;
        let path = self.paths.backup_path(db, id)?;
        if !path.is_file() {
            anyhow::bail!("no backup '{id}' for database '{db}'");
        }
        Ok(path)
    }

    /// Delete one snapshot. Irreversible.
    pub fn delete(&self, db: &str, id: &str) -> anyhow::Result<()> {
        self.enabled()?;
        let path = self.snapshot_path(db, id)?;
        std::fs::remove_file(&path).with_context(|| format!("delete {}", path.display()))?;
        Ok(())
    }

    /// Keep only the `keep` newest snapshots of `db` (0 = keep everything).
    /// Best-effort: a failure here never fails the snapshot that caused it.
    fn prune(&self, db: &str) {
        if self.config.keep == 0 {
            return;
        }
        let mut all = Vec::new();
        if self.collect(db, &mut all).is_err() {
            return;
        }
        sort_newest_first(&mut all);
        for old in all.into_iter().skip(self.config.keep) {
            if let Ok(path) = self.paths.backup_path(db, &old.id) { let _ = std::fs::remove_file(path); }
        }
    }
}

/// Process-wide counter behind the id suffix.
///
/// Scanning the directory for a free name is not enough: pruning deletes the
/// oldest snapshots, so the next scan would happily reuse a name that a client
/// still has in hand.
static SEQ: AtomicU64 = AtomicU64::new(0);

/// Ids are `"<unix_millis>-<n>"`: time-ordered, no date math, and never
/// reused within a run even at microsecond cadence.
fn next_id(dir: &Path) -> String {
    let ms = now_ms();
    loop {
        // Each attempt consumes a fresh counter value, so this always
        // progresses past names left behind by an earlier process.
        let id = format!("{ms}-{}", SEQ.fetch_add(1, Ordering::Relaxed));
        let taken =
            dir.join(format!("{id}.db")).exists() || dir.join(format!("{id}.db{PARTIAL}")).exists();
        if !taken { return id; }
    }
}

/// Numeric part of an id, used to order snapshots taken in the same
/// millisecond (`"…-10"` must sort after `"…-9"`, whatever the string says).
fn seq_of(id: &str) -> u64 {
    id.rsplit_once('-')
        .and_then(|(_, n)| n.parse().ok())
        .unwrap_or(0)
}

/// Newest first; ids break ties (and keep the order stable for equal mtimes).
fn sort_newest_first(list: &mut [BackupInfo]) {
    list.sort_by(|a, b| {
        b.created_ms
            .cmp(&a.created_ms)
            .then_with(|| seq_of(&b.id).cmp(&seq_of(&a.id)))
    });
}

fn remove_partials(dir: &Path) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path
            .file_name()
            .and_then(|s| s.to_str())
            .is_some_and(|n| n.ends_with(PARTIAL))
        {
            let _ = std::fs::remove_file(path);
        }
    }
}

/// Rename a finished snapshot into place. A failure must not leave the partial
/// behind, or the next run would prune it as stale.
fn publish(partial: &Path, final_path: &Path) -> anyhow::Result<()> {
    if let Err(e) = std::fs::rename(partial, final_path) {
        let _ = std::fs::remove_file(partial);
        return Err(e).with_context(|| format!("publish {}", final_path.display()));
    }
    Ok(())
}

/// `PRAGMA quick_check` the freshly written snapshot: a snapshot that cannot be
/// read back is worse than no snapshot, so it is refused rather than published.
fn verify_snapshot(to: &Connection, db: &str) -> anyhow::Result<()> {
    let check: String = to
        .query_row("PRAGMA quick_check", [], |r| r.get(0))
        .unwrap_or_else(|e| format!("quick_check failed: {e}"));
    if check != "ok" {
        anyhow::bail!("snapshot of '{db}' failed verification: {check}");
    }
    Ok(())
}

fn sync_file(path: &Path) -> anyhow::Result<()> {
    let opened = std::fs::OpenOptions::new().read(true).write(true).open(path);
    let file = opened.with_context(|| format!("open {}", path.display()))?;
    file.sync_all().with_context(|| format!("fsync {}", path.display()))
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::DbConfig;

    fn store(root: &Path, config: BackupConfig) -> BackupStore {
        let paths = TinyPaths::from_root(root.to_path_buf());
        paths.ensure_dirs().unwrap();
        BackupStore::new(Arc::new(paths), Arc::new(config))
    }

    fn temp_root(prefix: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "tinydb-backup-{prefix}-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ))
    }

    /// A live database with one committed row, plus its path.
    fn seeded_db(root: &Path, name: &str, rows: i64) -> PathBuf {
        let paths = TinyPaths::from_root(root.to_path_buf());
        std::fs::create_dir_all(&paths.dbs_dir).unwrap();
        let path = paths.db_path(name).unwrap();
        let conn = Connection::open(&path).unwrap();
        DbConfig::default().apply(&conn).unwrap();
        conn.execute_batch("CREATE TABLE t(id INTEGER PRIMARY KEY, v TEXT)")
            .unwrap();
        for i in 0..rows {
            conn.execute("INSERT INTO t(v) VALUES(?1)", [format!("row{i}")])
                .unwrap();
        }
        path
    }

    fn row_count(path: &Path) -> i64 {
        let conn = Connection::open(path).unwrap();
        conn.query_row("SELECT COUNT(*) FROM t", [], |r| r.get(0))
            .unwrap()
    }

    #[test]
    fn snapshot_holds_committed_rows() {
        let root = temp_root("rows");
        let s = store(&root, BackupConfig::default());
        let db = seeded_db(&root, "shop", 3);
        let info = s.create("shop", &db).unwrap();
        assert_eq!(info.db, "shop");
        assert!(info.bytes > 0, "snapshot must not be empty");
        let snap = s.snapshot_path("shop", &info.id).unwrap();
        assert_eq!(row_count(&snap), 3);
        // The snapshot is a standalone file: no WAL sidecars needed to read it.
        assert!(!PathBuf::from(format!("{}-wal", snap.display())).exists());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn ids_are_unique_and_listed_newest_first() {
        let root = temp_root("ids");
        let s = store(
            &root,
            BackupConfig {
                keep: 0,
                ..BackupConfig::default()
            },
        );
        let db = seeded_db(&root, "shop", 1);
        let a = s.create("shop", &db).unwrap();
        let b = s.create("shop", &db).unwrap();
        assert_ne!(a.id, b.id, "same-second snapshots must not collide");
        let listed = s.list(Some("shop")).unwrap();
        assert_eq!(listed.len(), 2);
        assert_eq!(listed[0].id, b.id, "newest first");
        assert_eq!(s.list(None).unwrap().len(), 2);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn prune_keeps_the_newest_n() {
        let root = temp_root("prune");
        let s = store(
            &root,
            BackupConfig {
                keep: 2,
                ..BackupConfig::default()
            },
        );
        let db = seeded_db(&root, "shop", 1);
        let ids: Vec<String> = (0..4).map(|_| s.create("shop", &db).unwrap().id).collect();
        let listed = s.list(Some("shop")).unwrap();
        assert_eq!(listed.len(), 2, "old snapshots are pruned");
        assert_eq!(listed[0].id, ids[3]);
        assert_eq!(listed[1].id, ids[2]);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn delete_removes_only_that_snapshot() {
        let root = temp_root("delete");
        let s = store(&root, BackupConfig::default());
        let db = seeded_db(&root, "shop", 1);
        let a = s.create("shop", &db).unwrap();
        let b = s.create("shop", &db).unwrap();
        s.delete("shop", &a.id).unwrap();
        assert!(s.snapshot_path("shop", &a.id).is_err());
        assert!(s.snapshot_path("shop", &b.id).is_ok());
        // A second delete of the same id is an error, not a silent success.
        assert!(s.delete("shop", &a.id).is_err());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn stale_partials_are_cleaned_up() {
        let root = temp_root("partial");
        let s = store(&root, BackupConfig::default());
        let db = seeded_db(&root, "shop", 1);
        let dir = s.paths.backup_dir("shop").unwrap();
        std::fs::create_dir_all(&dir).unwrap();
        let stale = dir.join("1700000000-0.db.partial");
        std::fs::write(&stale, b"half a database").unwrap();
        s.create("shop", &db).unwrap();
        assert!(!stale.exists(), "a crashed copy must not linger");
        assert_eq!(
            s.list(Some("shop")).unwrap().len(),
            1,
            "partials are not listed"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn missing_database_and_bad_ids_are_errors() {
        let root = temp_root("errors");
        let s = store(&root, BackupConfig::default());
        let missing = TinyPaths::from_root(root.clone()).db_path("ghost").unwrap();
        assert!(s.create("ghost", &missing).is_err());
        assert!(s.snapshot_path("shop", "../escape").is_err());
        assert!(s.delete("shop", "nope").is_err());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn zero_timeout_and_no_verify_still_snapshot() {
        let root = temp_root("noverify");
        let s = store(
            &root,
            BackupConfig {
                timeout_ms: 0,
                verify: false,
                keep: 0,
                ..BackupConfig::default()
            },
        );
        let db = seeded_db(&root, "shop", 2);
        let info = s.create("shop", &db).unwrap();
        assert!(info.bytes > 0);
        assert_eq!(row_count(&s.snapshot_path("shop", &info.id).unwrap()), 2);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_source_that_cannot_be_copied_is_an_error() {
        let root = temp_root("badsrc");
        let s = store(&root, BackupConfig::default());
        let paths = TinyPaths::from_root(root.clone());
        std::fs::create_dir_all(&paths.dbs_dir).unwrap();
        // A directory "exists" but is not a file SQLite can open.
        assert!(s.create("shop", &paths.dbs_dir).is_err());
        // A file that exists but holds no database: the copy step fails.
        let garbage = paths.dbs_dir.join("shop.db");
        std::fs::write(&garbage, b"this is not a sqlite database").unwrap();
        let err = s.create("shop", &garbage).unwrap_err().to_string();
        assert!(!err.is_empty(), "{err}");
        // Nothing half-written is left behind.
        assert_eq!(s.list(Some("shop")).unwrap().len(), 0);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_busy_source_times_out_instead_of_hanging() {
        let root = temp_root("busy");
        let s = store(
            &root,
            BackupConfig {
                timeout_ms: 1,
                ..BackupConfig::default()
            },
        );
        let paths = TinyPaths::from_root(root.clone());
        std::fs::create_dir_all(&paths.dbs_dir).unwrap();
        let db = paths.db_path("shop").unwrap();
        // A rollback-journal database (no WAL), held exclusively by another
        // connection: every backup step answers BUSY.
        {
            let c = Connection::open(&db).unwrap();
            c.execute_batch(
                "CREATE TABLE t(id INTEGER PRIMARY KEY);
                 INSERT INTO t DEFAULT VALUES;",
            )
            .unwrap();
        }
        let locker = Connection::open(&db).unwrap();
        locker.execute_batch("BEGIN EXCLUSIVE").unwrap();
        let res = s.create("shop", &db);
        locker.execute_batch("ROLLBACK").unwrap();
        let err = res.unwrap_err().to_string();
        assert!(err.contains("timed out"), "{err}");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn verification_refuses_a_corrupt_or_unreadable_snapshot() {
        let root = temp_root("verify");
        std::fs::create_dir_all(&root).unwrap();
        // Not a database at all: quick_check itself errors.
        let garbage = root.join("garbage.db");
        std::fs::write(&garbage, vec![0x41u8; 8192]).unwrap();
        let conn = Connection::open(&garbage).unwrap();
        let err = verify_snapshot(&conn, "shop").unwrap_err().to_string();
        drop(conn);
        assert!(err.contains("failed verification"), "{err}");
        // Structurally corrupt pages: quick_check reports the damage.
        let corrupt = root.join("corrupt.db");
        {
            let c = Connection::open(&corrupt).unwrap();
            c.execute_batch("CREATE TABLE t(id INTEGER PRIMARY KEY, v BLOB)")
                .unwrap();
            for i in 0..100u8 {
                c.execute("INSERT INTO t(v) VALUES(?1)", [vec![i; 2000]])
                    .unwrap();
            }
        }
        let mut bytes = std::fs::read(&corrupt).unwrap();
        for b in &mut bytes[4096 * 2..4096 * 4] {
            *b = 0xff;
        }
        std::fs::write(&corrupt, &bytes).unwrap();
        let conn = Connection::open(&corrupt).unwrap();
        let err = verify_snapshot(&conn, "shop").unwrap_err().to_string();
        drop(conn);
        assert!(err.contains("failed verification"), "{err}");
        // A healthy snapshot passes and stays publishable.
        let good = root.join("good.db");
        let c = Connection::open(&good).unwrap();
        assert!(verify_snapshot(&c, "shop").is_ok());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_publish_that_cannot_replace_the_target_cleans_up() {
        let root = temp_root("publish");
        std::fs::create_dir_all(&root).unwrap();
        let partial = root.join("x.db.partial");
        std::fs::write(&partial, b"half a database").unwrap();
        // A non-empty directory cannot be replaced by a plain file.
        let blocker = root.join("x.db");
        std::fs::create_dir_all(blocker.join("inside")).unwrap();
        let err = publish(&partial, &blocker).unwrap_err().to_string();
        assert!(err.contains("publish"), "{err}");
        assert!(!partial.exists(), "the partial is not left behind");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn listing_skips_junk_and_tolerates_a_missing_backups_dir() {
        let root = temp_root("junk");
        let s = store(&root, BackupConfig::default());
        // Nothing snapshotted yet: an empty list, not an error.
        assert!(s.list(None).unwrap().is_empty());
        assert!(s.list(Some("shop")).unwrap().is_empty());
        let db = seeded_db(&root, "shop", 1);
        let info = s.create("shop", &db).unwrap();
        let dir = s.paths.backup_dir("shop").unwrap();
        // Things that cannot be snapshots are skipped, never listed.
        std::fs::write(dir.join("notes.txt"), b"x").unwrap();
        std::fs::write(dir.join("bad!id.db"), b"x").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt;
            let odd = std::ffi::OsString::from_vec(b"odd\xff.db".to_vec());
            std::fs::write(dir.join(odd), b"x").unwrap();
            std::os::unix::fs::symlink(root.join("gone"), dir.join("link.db")).unwrap();
            // A stray file and an unreachable directory directly under backups/.
            std::fs::write(s.paths.backups_dir.join("stray"), b"x").unwrap();
            let odd_dir = std::ffi::OsString::from_vec(b"odd\xfe".to_vec());
            std::fs::create_dir_all(s.paths.backups_dir.join(odd_dir)).unwrap();
        }
        std::fs::create_dir_all(s.paths.backups_dir.join("bad name")).unwrap();
        let listed = s.list(None).unwrap();
        assert_eq!(listed.len(), 1, "{listed:?}");
        assert_eq!(listed[0].id, info.id);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn listing_reports_an_unreadable_backups_dir() {
        let root = temp_root("unreadable");
        let s = store(&root, BackupConfig::default());
        std::fs::remove_dir_all(&s.paths.backups_dir).unwrap();
        std::fs::write(&s.paths.backups_dir, b"not a directory").unwrap();
        assert!(s.list(None).is_err());
        assert!(s.list(Some("shop")).is_err());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn pruning_gives_up_quietly_when_it_cannot_list() {
        let root = temp_root("prunefail");
        let s = store(
            &root,
            BackupConfig {
                keep: 1,
                ..BackupConfig::default()
            },
        );
        let dir = s.paths.backups_dir.clone();
        std::fs::remove_dir_all(&dir).unwrap();
        std::fs::write(&dir, b"not a directory").unwrap();
        // Best effort: a snapshot must never fail because pruning cannot list.
        s.prune("shop");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn next_id_skips_names_already_on_disk() {
        let root = temp_root("nextid");
        std::fs::create_dir_all(&root).unwrap();
        let seq = SEQ.load(Ordering::Relaxed);
        let ms = now_ms();
        // Reserve the next few names, half as snapshots and half as partials.
        for m in ms..ms + 3 {
            for s in seq..seq + 64 {
                if s % 2 == 0 {
                    std::fs::write(root.join(format!("{m}-{s}.db")), b"x").unwrap();
                } else {
                    std::fs::write(root.join(format!("{m}-{s}.db{PARTIAL}")), b"x").unwrap();
                }
            }
        }
        let id = next_id(&root);
        assert!(!root.join(format!("{id}.db")).exists());
        assert!(!root.join(format!("{id}.db{PARTIAL}")).exists());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn ids_in_the_same_millisecond_order_by_their_numeric_suffix() {
        // Ties on `created_ms` are broken numerically, not lexically: "…-10"
        // is newer than "…-9" however the strings compare.
        assert_eq!(seq_of("1700000000-9"), 9);
        assert_eq!(seq_of("1700000000-10"), 10);
        assert_eq!(seq_of("nonsense"), 0);
        assert_eq!(seq_of("1700000000-not-a-number"), 0);
        let mut list = vec![
            BackupInfo {
                id: "1700000000-2".into(),
                db: "s".into(),
                bytes: 1,
                created_ms: 5,
            },
            BackupInfo {
                id: "1700000000-10".into(),
                db: "s".into(),
                bytes: 1,
                created_ms: 5,
            },
            BackupInfo {
                id: "1700000000-9".into(),
                db: "s".into(),
                bytes: 1,
                created_ms: 5,
            },
        ];
        sort_newest_first(&mut list);
        let ids: Vec<&str> = list.iter().map(|b| b.id.as_str()).collect();
        assert_eq!(ids, ["1700000000-10", "1700000000-9", "1700000000-2"]);
    }

    #[test]
    fn remove_partials_tolerates_a_missing_dir() {
        let root = temp_root("nopartials");
        remove_partials(&root.join("absent"));
    }

    #[test]
    fn disabled_store_refuses_everything() {
        let root = temp_root("disabled");
        let s = store(
            &root,
            BackupConfig {
                enabled: false,
                ..BackupConfig::default()
            },
        );
        let db = seeded_db(&root, "shop", 1);
        let err = s.create("shop", &db).unwrap_err().to_string();
        assert!(err.contains("disabled"), "{err}");
        assert!(s.list(None).is_err());
        let _ = std::fs::remove_dir_all(&root);
    }
}
