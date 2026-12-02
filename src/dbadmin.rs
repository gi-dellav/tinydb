use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::Context;

use crate::config::DbConfig;
use crate::db::{ReadPool, WriteRegistry};
use crate::paths::{TinyPaths, validate_db_name};

/// Filesystem lifecycle for logical databases (list / create / drop).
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
            writes,
            reads,
            lock: Mutex::new(()),
        }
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

/// Delete `path` plus its `-wal`/`-shm`/`-journal` sidecars.
fn remove_db_files(path: &Path) -> anyhow::Result<()> {
    let base = path.to_string_lossy().to_string();
    for suffix in ["-wal", "-shm", "-journal"] {
        let _ = std::fs::remove_file(PathBuf::from(format!("{base}{suffix}")));
    }
    // A reader checked out just before eviction may still hold the file on
    // platforms where that blocks deletion; retry briefly instead of failing.
    let mut last: Option<std::io::Error> = None;
    for _ in 0..5 {
        match std::fs::remove_file(path) {
            Ok(()) => return Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => {
                last = Some(e);
                std::thread::sleep(Duration::from_millis(20));
            }
        }
    }
    match last {
        Some(e) => anyhow::bail!("could not delete {}: {e}", path.display()),
        None => Ok(()),
    }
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
}
