//! Tests moved out of `tinydb::backup`.

#![cfg(feature = "backup")]

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering;

use rusqlite::Connection;
use tinydb::backup::{
    BackupStore, PARTIAL, SEQ, next_id, now_ms, publish, remove_partials, seq_of,
    sort_newest_first, verify_snapshot,
};
use tinydb::config::{BackupConfig, DbConfig};
use tinydb::paths::TinyPaths;
use tinydb_proto_lib::BackupInfo;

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
    // The copy is one complete file: nothing is written beside it.
    for suffix in ["-wal", "-shm", "-journal"] {
        assert!(
            !PathBuf::from(format!("{}{suffix}", snap.display())).exists(),
            "snapshot must be standalone"
        );
    }
    // Standalone means readable with no sidecar anywhere: a copy of it read
    // from a place where no sidecar can exist still holds the committed rows.
    let isolated = root.join("isolated.db");
    std::fs::copy(&snap, &isolated).unwrap();
    assert_eq!(row_count(&isolated), 3);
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
    // A stray file directly under backups/.
    std::fs::write(s.paths.backups_dir.join("stray"), b"x").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(root.join("gone"), dir.join("link.db")).unwrap();
    // Names the server cannot represent as `&str`. macOS (APFS/HFS+) refuses
    // to create non-UTF-8 filenames at all (EILSEQ), so they exist on Linux.
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::ffi::OsStringExt;
        let odd = std::ffi::OsString::from_vec(b"odd\xff.db".to_vec());
        std::fs::write(dir.join(odd), b"x").unwrap();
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
