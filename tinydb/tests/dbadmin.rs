//! Tests moved out of `tinydb::dbadmin`.

use std::path::PathBuf;
use std::sync::Arc;

use serde_json::Value;
#[cfg(feature = "backup")]
use tinydb::config::BackupConfig;
use tinydb::config::DbConfig;
use tinydb::db::{ReadPool, WriteRegistry};
use tinydb::dbadmin::{DbAdmin, remove_db_files};
use tinydb::paths::TinyPaths;

fn admin(root: PathBuf) -> (DbAdmin, WriteRegistry, ReadPool, Arc<TinyPaths>) {
    let paths = TinyPaths::from_root(root.clone());
    paths.ensure_dirs().unwrap();
    let paths = Arc::new(paths);
    let config = Arc::new(DbConfig::default());
    let writes = WriteRegistry::new(paths.clone(), config.clone(), Arc::default());
    let reads = ReadPool::new(paths.clone(), config.clone(), Arc::default());
    let admin = DbAdmin::new(paths.clone(), config, writes.clone(), reads.clone());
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
        .submit(
            "shop",
            "CREATE TABLE t(id INTEGER PRIMARY KEY)".into(),
            vec![],
        )
        .await
        .unwrap();
    let no_params: Vec<Value> = vec![];
    reads
        .read("shop", "SELECT COUNT(*) FROM t", &no_params)
        .unwrap();

    admin.drop_db("shop").unwrap();
    assert!(!paths.db_path("shop").unwrap().exists());
    assert_eq!(admin.list().unwrap(), vec!["#users".to_string()]);

    // Re-creating the same name after a drop works (no stale tombstone).
    admin.create("shop").unwrap();
    writes
        .submit(
            "shop",
            "CREATE TABLE t2(id INTEGER PRIMARY KEY)".into(),
            vec![],
        )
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

fn admin_without_dirs(root: PathBuf) -> (DbAdmin, WriteRegistry, ReadPool, Arc<TinyPaths>) {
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
    let root = temp_root("dirskip");
    let (admin, _w, _r, paths) = admin(root.clone());
    admin.create("keep").unwrap();
    std::fs::create_dir_all(paths.dbs_dir.join("subdir")).unwrap();
    // A file whose name is not UTF-8 cannot be a logical database name.
    // macOS (APFS/HFS+) refuses to create such names at all (EILSEQ), so
    // they only exist on Linux.
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::ffi::OsStringExt;
        let odd = std::ffi::OsString::from_vec(b"odd\xff.db".to_vec());
        std::fs::write(paths.dbs_dir.join(odd), b"x").unwrap();
    }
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
        let store = Arc::new(tinydb::backup::BackupStore::new(
            paths.clone(),
            Arc::new(BackupConfig::default()),
        ));
        let admin =
            DbAdmin::new(paths.clone(), config, writes.clone(), reads.clone()).with_backups(store);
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

    fn journal_mode(path: PathBuf) -> String {
        let conn = rusqlite::Connection::open(path).unwrap();
        conn.query_row("PRAGMA journal_mode", [], |r| r.get(0))
            .unwrap()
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
        // A restored file must stand alone: it is staged in rollback-journal
        // mode, so a read-only connection can open it before anyone writes
        // (a WAL file without sidecars cannot be opened read-only on macOS).
        assert_eq!(journal_mode(paths.db_path("w").unwrap()), "delete");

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

    #[test]
    fn a_scheduled_round_snapshots_each_database_once() {
        let root = temp_root("schedule");
        let (admin, _writes, _reads) = with_backups(root.clone());
        admin.create("shop").unwrap();
        let paths = TinyPaths::from_root(root.clone());
        // The server always creates users.db before the scheduler starts.
        tinydb::users::create_user_direct(
            &paths.users_db,
            &DbConfig::default(),
            "root",
            "password",
            tinydb::users::Role::Admin,
        )
        .unwrap();
        let config = BackupConfig {
            every_s: 3_600,
            ..BackupConfig::default()
        };
        let every_ms = tinydb::schedule::interval_ms(&config).unwrap();

        // Nothing has been snapshotted yet, so every database is due — the
        // users DB included (its snapshots carry password hashes).
        assert_eq!(
            tinydb::schedule::run_once(&admin, &paths, &config, every_ms),
            2
        );
        assert_eq!(admin.backups_of(Some("shop")).unwrap().len(), 1);
        assert_eq!(admin.backups_of(Some("#users")).unwrap().len(), 1);

        // A second round inside the window finds nothing due, so a restart or
        // an extra tick never piles up snapshots.
        assert_eq!(
            tinydb::schedule::run_once(&admin, &paths, &config, every_ms),
            0
        );
        assert_eq!(admin.backups_of(Some("shop")).unwrap().len(), 1);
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
