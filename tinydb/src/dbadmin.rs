use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::Context;

#[cfg(feature = "backup")]
use crate::backup::BackupStore;
use crate::config::DbConfig;
use crate::db::{ReadPool, WriteRegistry};
use crate::paths::{TinyPaths, validate_db_name};
#[cfg(feature = "backup")]
use tinydb_proto_lib::BackupInfo;

/// Filesystem lifecycle for logical databases (list / create / drop, plus
/// snapshot/restore when the `backup` feature is on).
///
/// A "database" is just `dbs/<name>.db`, so these operations must first tear
/// down the writer thread and pooled read connections that hold open handles
/// for the name. Every operation takes `lock`, so two admin ops can never
/// interleave on the same name.
pub struct DbAdmin {
    paths: Arc<TinyPaths>,
    config: Arc<DbConfig>,
    writes: WriteRegistry,
    reads: ReadPool,
    /// `None` when the crate is built without the `backup` feature.
    #[cfg(feature = "backup")]
    backups: Option<Arc<BackupStore>>,
    lock: Mutex<()>,
}

impl DbAdmin {
    pub fn new(
        paths: Arc<TinyPaths>,
        config: Arc<DbConfig>,
        writes: WriteRegistry,
        reads: ReadPool,
    ) -> Self {
        Self {
            paths,
            config,
            #[cfg(feature = "backup")]
            backups: None,
            writes,
            reads,
            lock: Mutex::new(()),
        }
    }

    /// Enable snapshot/restore. Without this call (or without the `backup`
    /// feature) the server reports backups as unsupported.
    #[cfg(feature = "backup")]
    pub fn with_backups(mut self, backups: Arc<BackupStore>) -> Self {
        self.backups = Some(backups);
        self
    }

    /// Every logical database name, sorted. `#users` always exists.
    pub fn list(&self) -> anyhow::Result<Vec<String>> {
        let dir = match std::fs::read_dir(&self.paths.dbs_dir) {
            Ok(d) => d,
            // Nothing created yet: only the users DB exists.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Ok(vec!["#users".to_string()]);
            }
            Err(e) => {
                return Err(e).with_context(|| format!("read {}", self.paths.dbs_dir.display()));
            }
        };
        let mut names = vec!["#users".to_string()];
        for entry in dir {
            let path = entry?.path();
            if !path.is_file() || path.extension().and_then(|e| e.to_str()) != Some("db") {
                continue;
            }
            let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
                continue;
            };
            // Skip files a human dropped in by hand that could never be a
            // valid logical name (they are unreachable over the protocol).
            if validate_db_name(stem).is_ok() {
                names.push(stem.to_string());
            }
        }
        names.sort();
        names.dedup();
        Ok(names)
    }

    /// Create an empty database. Fails if the name already exists.
    pub fn create(&self, name: &str) -> anyhow::Result<()> {
        let _guard = self.lock.lock().unwrap();
        validate_db_name(name)?;
        if TinyPaths::is_users_alias(name) {
            anyhow::bail!("'{name}' is reserved for the users database");
        }
        std::fs::create_dir_all(&self.paths.dbs_dir)?;
        let path = self.paths.db_path(name)?;
        // `create_new` reserves the name atomically, so two concurrent creates
        // cannot both believe they won.
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
        {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                anyhow::bail!("database '{name}' already exists");
            }
            Err(e) => return Err(e).with_context(|| format!("create {}", path.display())),
        }
        // Apply pragmas now so the file is a real WAL database with our tuning
        // before any client can query it.
        let init = rusqlite::Connection::open(&path)
            .context("open new database")
            .and_then(|conn| self.config.apply(&conn).context("apply pragmas"));
        if let Err(e) = init {
            let _ = std::fs::remove_file(&path);
            anyhow::bail!("could not initialise '{name}': {e:#}");
        }
        self.writes.clear_closing(name);
        Ok(())
    }

    /// Delete a database (file + WAL sidecars). Irreversible.
    pub fn drop_db(&self, name: &str) -> anyhow::Result<()> {
        let _guard = self.lock.lock().unwrap();
        validate_db_name(name)?;
        if TinyPaths::is_users_alias(name) {
            anyhow::bail!("'{name}' is the users database and cannot be dropped");
        }
        let path = self.paths.db_path(name)?;
        if !path.exists() {
            anyhow::bail!("database '{name}' does not exist");
        }
        let res = (|| {
            // Close the writer (joins its thread) and evict pooled readers so
            // no handle keeps writing into the deleted file.
            self.writes.close_db(name)?;
            self.reads.evict(name);
            remove_db_files(&path)
        })();
        // Never leave the name wedged as Closing, even after a failure.
        self.writes.clear_closing(name);
        res
    }
}

#[cfg(feature = "backup")]
impl DbAdmin {
    fn backups(&self) -> anyhow::Result<&Arc<BackupStore>> {
        self.backups.as_ref().ok_or_else(|| {
            anyhow::anyhow!("backups are not supported by this build (no `backup` feature)")
        })
    }

    /// Take a snapshot of `name`. The writer keeps running: SQLite's online
    /// backup API copies a consistent image without blocking it.
    pub fn backup(&self, name: &str) -> anyhow::Result<BackupInfo> {
        let _guard = self.lock.lock().unwrap();
        validate_db_name(name)?;
        let store = self.backups()?;
        let path = self.paths.db_path(name)?;
        if !path.is_file() {
            anyhow::bail!("database '{name}' does not exist");
        }
        store.create(name, &path)
    }

    /// Snapshots of one database, or of every database when `name` is `None`.
    pub fn backups_of(&self, name: Option<&str>) -> anyhow::Result<Vec<BackupInfo>> {
        let _guard = self.lock.lock().unwrap();
        if let Some(name) = name {
            validate_db_name(name)?;
        }
        self.backups()?.list(name)
    }

    /// Delete one snapshot.
    pub fn delete_backup(&self, name: &str, id: &str) -> anyhow::Result<()> {
        let _guard = self.lock.lock().unwrap();
        validate_db_name(name)?;
        self.backups()?.delete(name, id)
    }

    /// Replace database `name` with snapshot `id`.
    ///
    /// A safety snapshot of the current file is taken first (and returned, so
    /// the client can show the undo id), then the writer thread is closed and
    /// joined, pooled readers are evicted, and the snapshot is copied into
    /// place atomically (temp file + rename) with the target's WAL sidecars
    /// removed — a stale WAL would otherwise be replayed onto restored pages.
    pub fn restore(&self, name: &str, id: &str) -> anyhow::Result<Option<BackupInfo>> {
        let _guard = self.lock.lock().unwrap();
        validate_db_name(name)?;
        let store = self.backups()?;
        let snapshot = store.snapshot_path(name, id)?;
        let path = self.paths.db_path(name)?;
        std::fs::create_dir_all(&self.paths.dbs_dir)?;

        let mut undo = None;
        if path.is_file() {
            // Best-effort: a failed safety snapshot must not block the restore
            // the operator explicitly asked for, but it must be reported.
            match store.create(name, &path) {
                Ok(info) => undo = Some(info),
                Err(e) => eprintln!("warning: pre-restore snapshot of '{name}' failed: {e:#}"),
            }
        }

        let res = (|| {
            self.writes.close_db(name)?;
            self.reads.evict(name);
            let tmp = self
                .paths
                .dbs_dir
                .join(format!(".{name}.db.restore-{}.tmp", std::process::id()));
            let copied: anyhow::Result<()> = (|| {
                std::fs::copy(&snapshot, &tmp)
                    .with_context(|| format!("copy {} to {}", snapshot.display(), tmp.display()))?;
                standalone_journal(&tmp)?;
                let f = std::fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open(&tmp)
                    .with_context(|| format!("open {}", tmp.display()))?;
                f.sync_all()
                    .with_context(|| format!("fsync {}", tmp.display()))?;
                Ok(())
            })();
            if let Err(e) = copied {
                let _ = std::fs::remove_file(&tmp);
                return Err(e);
            }
            // Sidecars belong to the pages we are about to overwrite.
            remove_sidecars(&path);
            if let Err(e) = std::fs::rename(&tmp, &path) {
                let _ = std::fs::remove_file(&tmp);
                return Err(e).with_context(|| format!("replace {}", path.display()));
            }
            Ok(())
        })();
        self.writes.clear_closing(name);
        res.map(|()| undo)
    }
}

/// Put a staged restore copy back in rollback-journal mode.
///
/// The copy inherits the snapshot's page-1 header, WAL included, but no
/// `-wal`/`-shm`: reading such a file needs those sidecars to be created
/// first, and a read-only connection cannot do that everywhere (Apple's
/// SQLite refuses, so reads of a restored database failed on macOS). A
/// rollback-journal file is standalone and readable as it is; the writer
/// switches it back to WAL when it next opens the database.
fn standalone_journal(path: &Path) -> anyhow::Result<()> {
    let conn =
        rusqlite::Connection::open(path).with_context(|| format!("open {}", path.display()))?;
    conn.execute_batch("PRAGMA journal_mode=DELETE;")
        .with_context(|| format!("reset journal mode of {}", path.display()))
}

/// Delete the `-wal`/`-shm`/`-journal` files belonging to `path`.
///
/// They describe pages of the main file, so they are stale the moment it is
/// replaced or deleted; replaying them onto new pages would corrupt them.
pub fn remove_sidecars(path: &Path) {
    let base = path.to_string_lossy().to_string();
    for suffix in ["-wal", "-shm", "-journal"] {
        let _ = std::fs::remove_file(PathBuf::from(format!("{base}{suffix}")));
    }
}

/// Delete `path` plus its `-wal`/`-shm`/`-journal` sidecars.
pub fn remove_db_files(path: &Path) -> anyhow::Result<()> {
    remove_sidecars(path);
    // A reader checked out just before eviction may still hold the file on
    // platforms where that blocks deletion; retry briefly instead of failing.
    let mut last = std::io::Error::other("delete retries exhausted");
    for _ in 0..5 {
        match std::fs::remove_file(path) {
            Ok(()) => return Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => {
                last = e;
                std::thread::sleep(Duration::from_millis(20));
            }
        }
    }
    anyhow::bail!("could not delete {}: {last}", path.display())
}
