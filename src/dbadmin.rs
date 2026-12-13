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
            let copied = std::fs::copy(&snapshot, &tmp)
                .with_context(|| format!("copy {} to {}", snapshot.display(), tmp.display()))
                .and_then(|_| {
                    let f = std::fs::OpenOptions::new()
                        .read(true)
                        .write(true)
                        .open(&tmp)?;
                    f.sync_all()?;
                    Ok(())
                });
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

/// Delete the `-wal`/`-shm`/`-journal` files belonging to `path`.
///
/// They describe pages of the main file, so they are stale the moment it is
/// replaced or deleted; replaying them onto new pages would corrupt them.
fn remove_sidecars(path: &Path) {
    let base = path.to_string_lossy().to_string();
    for suffix in ["-wal", "-shm", "-journal"] {
        let _ = std::fs::remove_file(PathBuf::from(format!("{base}{suffix}")));
    }
}

/// Delete `path` plus its `-wal`/`-shm`/`-journal` sidecars.
fn remove_db_files(path: &Path) -> anyhow::Result<()> {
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

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    fn admin(root: PathBuf) -> (DbAdmin, WriteRegistry, ReadPool, Arc<TinyPaths>) {
        let paths = TinyPaths::from_root(root.clone());
        paths.ensure_dirs().unwrap();
        let paths = Arc::new(paths);
        let config = Arc::new(DbConfig::default());
        let writes = WriteRegistry::new(paths.clone(), config.clone(), Arc::default());
        let reads = ReadPool::new(paths.clone(), config.clone(), Arc::default());
        let admin = DbAdmin::new(
            paths.clone(),
            config,
            writes.clone(),
            reads.clone(),
        );
        (admin, writes, reads, paths)
    }

    fn temp_root(prefix: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "tinydb-dbadmin-{prefix}-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ))
    }

    #[tokio::test]
    async fn create_list_drop_cycle() {
        let root = temp_root("cycle");
        let (admin, writes, reads, paths) = admin(root.clone());

        assert_eq!(admin.list().unwrap(), vec!["#users".to_string()]);

        admin.create("shop").unwrap();
        assert!(paths.db_path("shop").unwrap().exists());
        assert_eq!(
            admin.list().unwrap(),
            vec!["#users".to_string(), "shop".to_string()]
        );

        // The new DB is immediately usable over the normal write/read path.
        writes
            .submit("shop", "CREATE TABLE t(id INTEGER PRIMARY KEY)".into(), vec![])
            .await
            .unwrap();
        let no_params: Vec<Value> = vec![];
        reads.read("shop", "SELECT COUNT(*) FROM t", &no_params).unwrap();

        admin.drop_db("shop").unwrap();
        assert!(!paths.db_path("shop").unwrap().exists());
        assert_eq!(admin.list().unwrap(), vec!["#users".to_string()]);

        // Re-creating the same name after a drop works (no stale tombstone).
        admin.create("shop").unwrap();
        writes
            .submit("shop", "CREATE TABLE t2(id INTEGER PRIMARY KEY)".into(), vec![])
            .await
            .unwrap();
        admin.drop_db("shop").unwrap();

        // A DB nobody ever queried has no writer thread or pooled reader:
        // dropping it must still work.
        admin.create("unused").unwrap();
        admin.drop_db("unused").unwrap();
        assert!(!paths.db_path("unused").unwrap().exists());

        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn drop_removes_wal_sidecars() {
        let root = temp_root("sidecar");
        let (admin, writes, _reads, paths) = admin(root.clone());
        admin.create("w").unwrap();
        writes
            .submit("w", "CREATE TABLE t(id INTEGER PRIMARY KEY)".into(), vec![])
            .await
            .unwrap();
        let base = paths.db_path("w").unwrap().to_string_lossy().to_string();
        assert!(
            PathBuf::from(format!("{base}-wal")).exists(),
            "WAL file should exist before the drop"
        );
        admin.drop_db("w").unwrap();
        assert!(!PathBuf::from(format!("{base}-wal")).exists());
        assert!(!PathBuf::from(format!("{base}-shm")).exists());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn rejects_bad_names_and_collisions() {
        let root = temp_root("errors");
        let (admin, _w, _r, _p) = admin(root.clone());
        admin.create("dup").unwrap();
        assert!(admin.create("dup").is_err(), "duplicate create");
        assert!(admin.create("#users").is_err(), "#users is reserved");
        assert!(admin.drop_db("#users").is_err(), "#users cannot be dropped");
        assert!(admin.create("bad/name").is_err());
        assert!(admin.create("../escape").is_err());
        assert!(admin.drop_db("nope").is_err(), "missing db");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn list_skips_foreign_files() {
        let root = temp_root("filter");
        let (admin, _w, _r, paths) = admin(root.clone());
        admin.create("keep").unwrap();
        // Files that are not reachable logical names are not advertised.
        std::fs::write(paths.dbs_dir.join("notes.txt"), b"x").unwrap();
        std::fs::write(paths.dbs_dir.join(".hidden.db"), b"x").unwrap();
        assert_eq!(
            admin.list().unwrap(),
            vec!["#users".to_string(), "keep".to_string()]
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn writes_fail_fast_while_closing() {
        let root = temp_root("closing");
        let (admin, writes, _reads, _paths) = admin(root.clone());
        admin.create("c").unwrap();
        writes
            .submit("c", "CREATE TABLE t(id INTEGER PRIMARY KEY)".into(), vec![])
            .await
            .unwrap();
        writes.close_db("c").unwrap();
        let err = writes
            .submit("c", "INSERT INTO t(id) VALUES(1)".into(), vec![])
            .await
            .unwrap_err();
        assert!(format!("{err:#}").contains("administrator"), "{err:#}");
        // Clearing the tombstone opens a fresh writer on the same file.
        writes.clear_closing("c");
        writes
            .submit("c", "INSERT INTO t(id) VALUES(1)".into(), vec![])
            .await
            .unwrap();
        let _ = std::fs::remove_dir_all(&root);
    }

    fn admin_without_dirs(
        root: PathBuf,
    ) -> (DbAdmin, WriteRegistry, ReadPool, Arc<TinyPaths>) {
        let paths = Arc::new(TinyPaths::from_root(root));
        let config = Arc::new(DbConfig::default());
        let writes = WriteRegistry::new(paths.clone(), config.clone(), Arc::default());
        let reads = ReadPool::new(paths.clone(), config.clone(), Arc::default());
        let admin = DbAdmin::new(paths.clone(), config, writes.clone(), reads.clone());
        (admin, writes, reads, paths)
    }

    #[test]
    fn list_tolerates_a_missing_or_unreadable_dbs_dir() {
        let root = temp_root("nodirs");
        let (admin, _w, _r, paths) = admin_without_dirs(root.clone());
        // Nothing created yet: only the users DB exists.
        assert_eq!(admin.list().unwrap(), vec!["#users".to_string()]);
        // `dbs` as a regular file cannot be read as a directory.
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(&paths.dbs_dir, b"not a directory").unwrap();
        let err = admin.list().unwrap_err().to_string();
        assert!(err.contains("dbs"), "{err}");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn list_skips_directories_and_undecodable_names() {
        use std::os::unix::ffi::OsStringExt;
        let root = temp_root("dirskip");
        let (admin, _w, _r, paths) = admin(root.clone());
        admin.create("keep").unwrap();
        std::fs::create_dir_all(paths.dbs_dir.join("subdir")).unwrap();
        // A file whose name is not UTF-8 cannot be a logical database name.
        let odd = std::ffi::OsString::from_vec(b"odd\xff.db".to_vec());
        std::fs::write(paths.dbs_dir.join(odd), b"x").unwrap();
        assert_eq!(
            admin.list().unwrap(),
            vec!["#users".to_string(), "keep".to_string()]
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(feature = "backup")]
    #[test]
    fn backups_are_refused_without_a_store() {
        let root = temp_root("nostore");
        let (admin, _w, _r, _p) = admin(root.clone());
        admin.create("shop").unwrap();
        for err in [
            admin.backup("shop").unwrap_err().to_string(),
            admin.backups_of(None).unwrap_err().to_string(),
            admin.backups_of(Some("shop")).unwrap_err().to_string(),
            admin.delete_backup("shop", "b1").unwrap_err().to_string(),
            admin.restore("shop", "b1").unwrap_err().to_string(),
        ] {
            assert!(err.contains("not supported"), "{err}");
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn create_and_drop_report_filesystem_errors() {
        use std::os::unix::fs::PermissionsExt;
        let root = temp_root("fsperm");
        let (admin, _w, _r, paths) = admin(root.clone());
        admin.create("gone").unwrap();
        let dir = std::fs::metadata(&paths.dbs_dir).unwrap();
        let mut ro = dir.permissions();
        ro.set_mode(0o500);
        std::fs::set_permissions(&paths.dbs_dir, ro).unwrap();

        let err = admin.create("blocked").unwrap_err().to_string();
        assert!(err.contains("dbs"), "{err}");
        // Deletion retries before giving up, and says so.
        let err = admin.drop_db("gone").unwrap_err().to_string();
        assert!(err.contains("could not delete"), "{err}");

        let mut rw = std::fs::metadata(&paths.dbs_dir).unwrap().permissions();
        rw.set_mode(0o700);
        std::fs::set_permissions(&paths.dbs_dir, rw).unwrap();
        admin.drop_db("gone").unwrap();
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn deleting_an_already_missing_database_file_is_not_an_error() {
        let root = temp_root("missingfile");
        let (_admin, _w, _r, paths) = admin(root.clone());
        let missing = paths.db_path("never").unwrap();
        remove_db_files(&missing).unwrap();
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(feature = "backup")]
    mod backup {
        use super::*;

        /// `admin(root)` with a `BackupStore` attached, plus the same
        /// `ReadPool` instance the admin evicts — a second pool would keep a
        /// connection to the replaced file and serve stale pages.
        fn with_backups(root: PathBuf) -> (DbAdmin, WriteRegistry, ReadPool) {
            let paths = TinyPaths::from_root(root.clone());
            paths.ensure_dirs().unwrap();
            let paths = Arc::new(paths);
            let config = Arc::new(DbConfig::default());
            let writes = WriteRegistry::new(paths.clone(), config.clone(), Arc::default());
            let reads = ReadPool::new(paths.clone(), config.clone(), Arc::default());
            let store = Arc::new(crate::backup::BackupStore::new(
                paths.clone(),
                Arc::new(crate::config::BackupConfig::default()),
            ));
            let admin = DbAdmin::new(paths.clone(), config, writes.clone(), reads.clone())
                .with_backups(store);
            (admin, writes, reads)
        }

        async fn insert(writes: &WriteRegistry, db: &str, id: i64) {
            writes
                .submit(db, format!("INSERT INTO t(id) VALUES({id})"), vec![])
                .await
                .unwrap();
        }

        async fn count(reads: &ReadPool, db: &str) -> i64 {
            let no_params: Vec<Value> = vec![];
            let r = reads
                .read(db, "SELECT COUNT(*) FROM t", &no_params)
                .unwrap();
            r.rows[0][0].as_i64().unwrap()
        }

        #[tokio::test]
        async fn backup_then_restore_returns_the_old_rows() {
            let root = temp_root("restore");
            let (admin, writes, reads) = with_backups(root.clone());
            admin.create("shop").unwrap();
            writes
                .submit(
                    "shop",
                    "CREATE TABLE t(id INTEGER PRIMARY KEY)".into(),
                    vec![],
                )
                .await
                .unwrap();
            insert(&writes, "shop", 1).await;
            insert(&writes, "shop", 2).await;

            let snap = admin.backup("shop").unwrap();
            assert_eq!(snap.db, "shop");
            assert!(snap.bytes > 0);

            insert(&writes, "shop", 3).await;
            assert_eq!(count(&reads, "shop").await, 3);

            // No undo snapshot has any rows yet; restoring takes one first.
            let undo = admin
                .restore("shop", &snap.id)
                .unwrap()
                .expect("the pre-restore data must be snapshotted so a wrong restore is undoable");
            assert_eq!(count(&reads, "shop").await, 2, "restored rows are back");

            // The undo snapshot holds the 3-row state, and it lists alongside.
            let ids: Vec<String> = admin
                .backups_of(Some("shop"))
                .unwrap()
                .into_iter()
                .map(|b| b.id)
                .collect();
            assert!(ids.contains(&undo.id));

            // Restoring the undo snapshot puts the newer rows back.
            admin.restore("shop", &undo.id).unwrap();
            assert_eq!(count(&reads, "shop").await, 3);
            let _ = std::fs::remove_dir_all(&root);
        }

        #[tokio::test]
        async fn restore_leaves_no_stale_wal_and_keeps_writes_working() {
            let root = temp_root("restore-wal");
            let (admin, writes, reads) = with_backups(root.clone());
            let paths = TinyPaths::from_root(root.clone());
            admin.create("w").unwrap();
            writes
                .submit("w", "CREATE TABLE t(id INTEGER PRIMARY KEY)".into(), vec![])
                .await
                .unwrap();
            insert(&writes, "w", 1).await;
            let snap = admin.backup("w").unwrap();
            insert(&writes, "w", 2).await;

            admin.restore("w", &snap.id).unwrap();
            let base = paths.db_path("w").unwrap().to_string_lossy().to_string();
            assert!(
                !PathBuf::from(format!("{base}-wal")).exists(),
                "stale WAL removed"
            );
            assert!(!PathBuf::from(format!("{base}-shm")).exists());

            // The name is usable immediately: the writer reopens the file.
            writes
                .submit("w", "INSERT INTO t(id) VALUES(9)".into(), vec![])
                .await
                .unwrap();
            assert_eq!(count(&reads, "w").await, 2, "1 restored row + 1 new");
            let _ = std::fs::remove_dir_all(&root);
        }

        #[tokio::test]
        async fn restore_of_an_unknown_snapshot_leaves_the_db_intact() {
            let root = temp_root("restore-missing");
            let (admin, writes, reads) = with_backups(root.clone());
            admin.create("keep").unwrap();
            writes
                .submit(
                    "keep",
                    "CREATE TABLE t(id INTEGER PRIMARY KEY)".into(),
                    vec![],
                )
                .await
                .unwrap();
            insert(&writes, "keep", 1).await;

            assert!(admin.restore("keep", "nope").is_err());
            assert_eq!(count(&reads, "keep").await, 1, "nothing was touched");
            // The writer tombstone was cleared, so writes still work.
            insert(&writes, "keep", 2).await;
            assert_eq!(count(&reads, "keep").await, 2);
            let _ = std::fs::remove_dir_all(&root);
        }

        #[cfg(unix)]
        fn set_mode(path: &std::path::Path, mode: u32) {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
        }

        #[cfg(unix)]
        #[tokio::test]
        async fn a_failed_safety_snapshot_is_reported_but_does_not_block_the_restore() {
            let root = temp_root("restore-warn");
            let (admin, writes, reads) = with_backups(root.clone());
            admin.create("w").unwrap();
            writes
                .submit("w", "CREATE TABLE t(id INTEGER PRIMARY KEY)".into(), vec![])
                .await
                .unwrap();
            insert(&writes, "w", 1).await;
            let snap = admin.backup("w").unwrap();
            insert(&writes, "w", 2).await;
            // The snapshot directory cannot take the undo snapshot any more.
            let dir = TinyPaths::from_root(root.clone()).backup_dir("w").unwrap();
            set_mode(&dir, 0o500);
            let res = admin.restore("w", &snap.id);
            set_mode(&dir, 0o700);
            assert!(res.unwrap().is_none(), "no undo snapshot could be taken");
            assert_eq!(count(&reads, "w").await, 1, "the restore still happened");
            let _ = std::fs::remove_dir_all(&root);
        }

        #[cfg(unix)]
        #[tokio::test]
        async fn a_restore_that_cannot_copy_reports_it_and_leaves_the_db_alone() {
            let root = temp_root("restore-copy");
            let (admin, writes, reads) = with_backups(root.clone());
            let paths = TinyPaths::from_root(root.clone());
            admin.create("w").unwrap();
            writes
                .submit("w", "CREATE TABLE t(id INTEGER PRIMARY KEY)".into(), vec![])
                .await
                .unwrap();
            insert(&writes, "w", 1).await;
            let snap = admin.backup("w").unwrap();
            // Read-only dbs dir: the snapshot cannot be staged into place.
            set_mode(&paths.dbs_dir, 0o500);
            let err = admin.restore("w", &snap.id).unwrap_err().to_string();
            set_mode(&paths.dbs_dir, 0o700);
            assert!(!err.is_empty(), "{err}");
            assert_eq!(count(&reads, "w").await, 1, "nothing was replaced");
            let _ = std::fs::remove_dir_all(&root);
        }

        #[tokio::test]
        async fn a_restore_that_cannot_replace_the_file_reports_it() {
            let root = temp_root("restore-rename");
            let (admin, writes, _reads) = with_backups(root.clone());
            let paths = TinyPaths::from_root(root.clone());
            admin.create("w").unwrap();
            writes
                .submit("w", "CREATE TABLE t(id INTEGER PRIMARY KEY)".into(), vec![])
                .await
                .unwrap();
            let snap = admin.backup("w").unwrap();
            admin.drop_db("w").unwrap();
            // A non-empty directory cannot be replaced by the snapshot file.
            std::fs::create_dir_all(paths.db_path("w").unwrap().join("blocker")).unwrap();
            let err = admin.restore("w", &snap.id).unwrap_err().to_string();
            assert!(err.contains("replace"), "{err}");
            let _ = std::fs::remove_dir_all(&root);
        }

        #[tokio::test]
        async fn backup_of_a_missing_database_is_an_error() {
            let root = temp_root("backup-missing");
            let (admin, _writes, _paths) = with_backups(root.clone());
            assert!(admin.backup("ghost").is_err());
            assert!(admin.restore("ghost", "b1").is_err());
            assert!(admin.delete_backup("ghost", "b1").is_err());
            // Bad ids never reach the filesystem.
            assert!(admin.restore("ghost", "../escape").is_err());
            let _ = std::fs::remove_dir_all(&root);
        }
    }
}
