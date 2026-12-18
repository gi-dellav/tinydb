//! Tests moved out of `tinydb::config`.

use tinydb::config::{
    DbConfig, JOURNAL_SIZE_LIMIT, MAX_RESULT_BYTES, STATEMENT_CACHE_CAPACITY, WAL_CHECKPOINT_BYTES,
};

#[test]
fn pragmas_take_effect() {
    let cfg = DbConfig::default();
    let conn = rusqlite::Connection::open_in_memory().unwrap();
    cfg.apply(&conn).unwrap();
    let sync: i64 = conn
        .query_row("PRAGMA synchronous", [], |r| r.get(0))
        .unwrap();
    assert_eq!(sync, 2, "FULL by default (durable commits)");
    let ts: i64 = conn
        .query_row("PRAGMA temp_store", [], |r| r.get(0))
        .unwrap();
    assert_eq!(ts, 2, "MEMORY by default (in-RAM sorts)");
}

#[test]
fn sync_normal_and_memory_opt_ins() {
    let cfg = DbConfig {
        sync_full: false,
        temp_store_memory: true,
        ..DbConfig::default()
    };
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
fn sme_defaults_take_effect() {
    let cfg = DbConfig::default();
    assert_eq!(cfg.cache_mb, 64);
    assert_eq!(cfg.mmap_mb, 256);
    assert!(cfg.read_pool_size <= 8);
    assert_eq!(STATEMENT_CACHE_CAPACITY, 256);
    assert_eq!(cfg.write_timeout_ms, 15_000);
    assert_eq!(cfg.read_timeout_ms, 60_000);
    assert_eq!(cfg.max_conns, 512);
    assert_eq!(cfg.max_line_bytes, 8 * 1024 * 1024);
    assert_eq!(cfg.max_rows, 256 * 1024);
    assert_eq!(cfg.max_result_bytes, MAX_RESULT_BYTES);
    // A 256k-row result of ordinary rows must not hit the byte ceiling first.
    assert!(MAX_RESULT_BYTES >= cfg.max_rows * 200);
    let conn = rusqlite::Connection::open_in_memory().unwrap();
    cfg.apply(&conn).unwrap();
    let cache: i64 = conn
        .query_row("PRAGMA cache_size", [], |r| r.get(0))
        .unwrap();
    assert_eq!(cache, -65536, "64 MiB page cache in KiB");
    let fk: i64 = conn
        .query_row("PRAGMA foreign_keys", [], |r| r.get(0))
        .unwrap();
    assert_eq!(fk, 1, "FK enforcement on");
    let ts: i64 = conn
        .query_row("PRAGMA trusted_schema", [], |r| r.get(0))
        .unwrap();
    assert_eq!(ts, 0, "trusted_schema off");
    let defensive = conn
        .db_config(rusqlite::config::DbConfig::SQLITE_DBCONFIG_DEFENSIVE)
        .unwrap();
    assert!(defensive, "defensive mode on");
    // wal_autocheckpoint only answers on file-backed DBs (:memory: has no WAL).
    let dir = std::env::temp_dir().join(format!(
        "tinydb-cfg-{}-{}",
        std::process::id(),
        rand::random::<u64>()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let fconn = rusqlite::Connection::open(dir.join("t.db")).unwrap();
    cfg.apply(&fconn).unwrap();
    // mmap_size only reports a value on file-backed DBs (:memory: has none).
    let mmap: i64 = fconn
        .query_row("PRAGMA mmap_size", [], |r| r.get(0))
        .unwrap();
    assert_eq!(mmap, 256 * 1024 * 1024, "256 MiB mmap window by default");
    let ckpt: i64 = fconn
        .query_row("PRAGMA wal_autocheckpoint", [], |r| r.get(0))
        .unwrap();
    assert_eq!(
        ckpt, 0,
        "auto-checkpoint disabled; writer checkpoints on idle"
    );
    let jsl: i64 = fconn
        .query_row("PRAGMA journal_size_limit", [], |r| r.get(0))
        .unwrap();
    assert_eq!(jsl, JOURNAL_SIZE_LIMIT);
    drop(fconn);
    let _ = std::fs::remove_dir_all(&dir);
    // best-effort maintenance must never fail
    DbConfig::optimize(&conn);
    DbConfig::checkpoint(&conn);
}

#[test]
fn validate_rejects_out_of_range() {
    assert!(DbConfig::default().validate().is_ok());
    for (name, bad) in [
        (
            "cache_mb",
            DbConfig {
                cache_mb: 0,
                ..DbConfig::default()
            },
        ),
        (
            "cache_mb",
            DbConfig {
                cache_mb: 4097,
                ..DbConfig::default()
            },
        ),
        (
            "mmap_mb",
            DbConfig {
                mmap_mb: 8193,
                ..DbConfig::default()
            },
        ),
        (
            "read_pool_size",
            DbConfig {
                read_pool_size: 0,
                ..DbConfig::default()
            },
        ),
        (
            "max_conns",
            DbConfig {
                max_conns: 0,
                ..DbConfig::default()
            },
        ),
        (
            "max_line_bytes",
            DbConfig {
                max_line_bytes: 1023,
                ..DbConfig::default()
            },
        ),
        (
            "max_result_bytes",
            DbConfig {
                max_result_bytes: MAX_RESULT_BYTES + 1,
                ..DbConfig::default()
            },
        ),
    ] {
        let err = bad.validate().unwrap_err().to_string();
        assert!(err.contains(name), "{err}");
    }
    // 0 = unlimited for both is allowed
    let unlimited = DbConfig {
        mmap_mb: 0,
        max_result_bytes: 0,
        ..DbConfig::default()
    };
    assert!(unlimited.validate().is_ok());
}

#[test]
fn temp_store_and_sync_strings() {
    assert_eq!(DbConfig::default().temp_store(), "MEMORY");
    let file = DbConfig {
        temp_store_memory: false,
        ..DbConfig::default()
    };
    assert_eq!(file.temp_store(), "FILE");
    assert_eq!(file.synchronous(), "FULL");
}

#[test]
fn checkpoint_if_large_only_checkpoints_a_big_wal() {
    let dir = std::env::temp_dir().join(format!(
        "tinydb-cfg-wal-{}-{}",
        std::process::id(),
        rand::random::<u64>()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("t.db");
    let conn = rusqlite::Connection::open(&db).unwrap();
    DbConfig::default().apply(&conn).unwrap();
    // No WAL sidecar at all: nothing to checkpoint, no error.
    DbConfig::checkpoint_if_large(&conn, &db);
    // A WAL past the threshold is checkpointed (best effort).
    let wal = std::path::PathBuf::from(format!("{}-wal", db.display()));
    std::fs::write(&wal, vec![0u8; WAL_CHECKPOINT_BYTES as usize + 1]).unwrap();
    DbConfig::checkpoint_if_large(&conn, &db);
    let _ = std::fs::remove_dir_all(&dir);
}
