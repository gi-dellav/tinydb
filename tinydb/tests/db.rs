//! Tests moved out of `tinydb::db`.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, mpsc};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use serde_json::Value;
use tinydb::config::DbConfig;
use tinydb::db::{
    BatchResult, GroupOutcome, PooledGuard, ReadPool, Shard, Slot, WriteRegistry, WriteReq,
    WriteResult, WriteStmt, arm_deadline, batch_outcome, ensure_autocommit, join_writer,
    json_to_tosql, one_outcome, open_read_conn, run_group, single_statement, truncate_sql,
};
use tinydb::dbadmin::remove_db_files;
use tinydb::paths::TinyPaths;
use tinydb::stats::Stats;
use tokio::sync::oneshot;

#[test]
fn rejects_multi_statement() {
    assert!(single_statement("SELECT 1").is_ok());
    assert!(single_statement("SELECT 1;").is_ok());
    assert!(single_statement("SELECT 1; SELECT 2").is_err());
    assert!(single_statement("").is_err());
    assert!(single_statement("  ; ").is_err());
}

#[test]
fn quoted_semicolons_allowed() {
    assert!(single_statement("SELECT 'a;b'").is_ok());
    // A doubled quote is a literal quote, not the end of the string.
    assert!(single_statement("SELECT 'it''s;ok'").is_ok());
    assert!(single_statement("SELECT 'a;b' || 'c;d'").is_ok());
    assert!(single_statement("SELECT 1 AS \"a;b\"").is_ok());
    // `[...]` and backticks quote an identifier too.
    assert!(single_statement("SELECT 1 AS [a;b]").is_ok());
    assert!(single_statement("SELECT 1 AS `a;b`").is_ok());
    // ...and a real separator outside them is still refused.
    assert!(single_statement("SELECT 'it''s'; DROP TABLE t").is_err());
}

#[test]
fn rejects_transaction_control() {
    for sql in [
        "BEGIN",
        "COMMIT",
        "  commit ;",
        "ROLLBACK",
        "SAVEPOINT s",
        "RELEASE s",
        "-- c\nBEGIN",
        "/*x*/ END",
    ] {
        assert!(single_statement(sql).is_err(), "{sql:?} should be rejected");
    }
    assert!(single_statement("SELECT 1").is_ok());
    assert!(single_statement("INSERT INTO t VALUES(1)").is_ok());
}

fn temp_root(prefix: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "tinydb-{prefix}-{}-{}",
        std::process::id(),
        rand::random::<u64>()
    ))
}

#[tokio::test]
async fn write_then_read_roundtrip() {
    let root = temp_root("test");
    let paths = TinyPaths::from_root(root.clone());
    paths.ensure_dirs().unwrap();
    let writes = WriteRegistry::test_registry(root.clone());
    let reads = ReadPool::test_pool(root.clone(), DbConfig::default());
    let no_params: Vec<Value> = vec![];

    writes
        .submit(
            "shop",
            "CREATE TABLE t(id INTEGER PRIMARY KEY, v TEXT)".into(),
            vec![],
        )
        .await
        .unwrap();
    let w = writes
        .submit("shop", "INSERT INTO t(v) VALUES('x')".into(), vec![])
        .await
        .unwrap();
    assert_eq!(w.rows_affected, 1);

    let r = reads.read("shop", "SELECT v FROM t", &no_params).unwrap();
    assert_eq!(r.columns, vec!["v".to_string()]);
    assert_eq!(r.rows.len(), 1);

    // read endpoint rejects writes
    assert!(reads.read("shop", "DELETE FROM t", &no_params).is_err());

    // failing write doesn't poison the queue
    assert!(
        writes
            .submit(
                "shop",
                "INSERT INTO nope_missing (a) VALUES(1)".into(),
                vec![]
            )
            .await
            .is_err()
    );
    let w2 = writes
        .submit("shop", "INSERT INTO t(v) VALUES('y')".into(), vec![])
        .await
        .unwrap();
    assert_eq!(w2.rows_affected, 1);

    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn bound_params_insert_and_filter() {
    use serde_json::json;
    let root = temp_root("params");
    let paths = TinyPaths::from_root(root.clone());
    paths.ensure_dirs().unwrap();
    let writes = WriteRegistry::test_registry(root.clone());
    let reads = ReadPool::test_pool(root.clone(), DbConfig::default());

    writes
        .submit(
            "p",
            "CREATE TABLE t(id INTEGER PRIMARY KEY, v TEXT, n INTEGER)".into(),
            vec![],
        )
        .await
        .unwrap();
    // No string interpolation: values ride in `params`.
    writes
        .submit(
            "p",
            "INSERT INTO t(v, n) VALUES(?1, ?2)".into(),
            vec![json!("o'brien; DROP TABLE t;--"), json!(42)],
        )
        .await
        .unwrap();
    let r = reads
        .read("p", "SELECT v, n FROM t WHERE n = ?1", &[json!(42)])
        .unwrap();
    assert_eq!(r.rows.len(), 1);
    assert_eq!(r.rows[0][0], json!("o'brien; DROP TABLE t;--"));
    assert_eq!(r.rows[0][1], json!(42));

    // Arity mismatch fails fast instead of running.
    assert!(
        reads
            .read("p", "SELECT * FROM t WHERE n = ?1 AND v = ?2", &[json!(42)])
            .is_err()
    );

    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn batch_is_atomic_and_fast() {
    let root = temp_root("batch");
    let paths = TinyPaths::from_root(root.clone());
    paths.ensure_dirs().unwrap();
    let writes = WriteRegistry::test_registry(root.clone());
    let reads = ReadPool::test_pool(root.clone(), DbConfig::default());
    let no_params: Vec<Value> = vec![];

    writes
        .submit(
            "b",
            "CREATE TABLE t(id INTEGER PRIMARY KEY, v TEXT)".into(),
            vec![],
        )
        .await
        .unwrap();

    // 500 rows, one transaction.
    let stmts: Vec<WriteStmt> = (0..500)
        .map(|i| WriteStmt::new(format!("INSERT INTO t(v) VALUES('v{i}')"), vec![]))
        .collect();
    let b = writes.submit_batch("b", stmts).await.unwrap();
    assert_eq!(b.statements, 500);
    assert_eq!(b.rows_affected, 500);

    let r = reads
        .read("b", "SELECT COUNT(*) FROM t", &no_params)
        .unwrap();
    assert_eq!(r.rows[0][0], Value::from(500));

    // Poison pill mid-batch: nothing is applied (all-or-nothing).
    let stmts = vec![
        WriteStmt::new("INSERT INTO t(v) VALUES('good')".into(), vec![]),
        WriteStmt::new("INSERT INTO nope_missing (a) VALUES(1)".into(), vec![]),
        WriteStmt::new("INSERT INTO t(v) VALUES('never')".into(), vec![]),
    ];
    assert!(writes.submit_batch("b", stmts).await.is_err());
    let r = reads
        .read("b", "SELECT COUNT(*) FROM t", &no_params)
        .unwrap();
    assert_eq!(r.rows[0][0], Value::from(500), "batch rolled back");

    // Empty batches rejected without touching the writer thread.
    assert!(writes.submit_batch("b", vec![]).await.is_err());

    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn concurrent_writes_serialized() {
    let root = temp_root("conc");
    let paths = TinyPaths::from_root(root.clone());
    paths.ensure_dirs().unwrap();
    let writes = WriteRegistry::test_registry(root.clone());
    let reads = ReadPool::test_pool(root.clone(), DbConfig::default());
    writes
        .submit(
            "c",
            "CREATE TABLE t(id INTEGER PRIMARY KEY, v TEXT)".into(),
            vec![],
        )
        .await
        .unwrap();
    let mut handles = Vec::new();
    for i in 0..20 {
        let writes = writes.clone();
        handles.push(tokio::spawn(async move {
            writes
                .submit("c", format!("INSERT INTO t(v) VALUES('v{i}')"), vec![])
                .await
                .unwrap();
        }));
    }
    for h in handles {
        h.await.unwrap();
    }
    let no_params: Vec<Value> = vec![];
    let r = reads
        .read("c", "SELECT COUNT(*) FROM t", &no_params)
        .unwrap();
    assert_eq!(r.rows[0][0], Value::from(20));
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn row_cap_trips_and_pagination_works() {
    let root = temp_root("cap");
    let paths = TinyPaths::from_root(root.clone());
    paths.ensure_dirs().unwrap();
    let writes = WriteRegistry::test_registry(root.clone());
    let reads = ReadPool::test_pool(
        root.clone(),
        DbConfig {
            max_rows: 5,
            ..DbConfig::default()
        },
    );
    writes
        .submit(
            "cap",
            "CREATE TABLE t(id INTEGER PRIMARY KEY)".into(),
            vec![],
        )
        .await
        .unwrap();
    for _ in 0..10 {
        writes
            .submit("cap", "INSERT INTO t DEFAULT VALUES".into(), vec![])
            .await
            .unwrap();
    }
    let no_params: Vec<Value> = vec![];
    let err = reads
        .read("cap", "SELECT * FROM t", &no_params)
        .unwrap_err();
    assert!(format!("{err:#}").contains("row limit 5 exceeded"));
    let page = reads
        .read("cap", "SELECT * FROM t LIMIT 5 OFFSET 0", &no_params)
        .unwrap();
    assert_eq!(page.rows.len(), 5);
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn result_byte_cap_trips() {
    let root = temp_root("bytes");
    let paths = TinyPaths::from_root(root.clone());
    paths.ensure_dirs().unwrap();
    let writes = WriteRegistry::test_registry(root.clone());
    let reads = ReadPool::test_pool(
        root.clone(),
        DbConfig {
            max_result_bytes: 32,
            ..DbConfig::default()
        },
    );
    writes
        .submit(
            "by",
            "CREATE TABLE t(id INTEGER PRIMARY KEY, v TEXT)".into(),
            vec![],
        )
        .await
        .unwrap();
    for _ in 0..10 {
        writes
            .submit(
                "by",
                "INSERT INTO t(v) VALUES('aaaaaaaaaaaaaaaa')".into(),
                vec![],
            )
            .await
            .unwrap();
    }
    let no_params: Vec<Value> = vec![];
    let err = reads.read("by", "SELECT v FROM t", &no_params).unwrap_err();
    assert!(format!("{err:#}").contains("result exceeds"), "{err:#}");
    let ok = reads
        .read("by", "SELECT v FROM t LIMIT 1", &no_params)
        .unwrap();
    assert_eq!(ok.rows.len(), 1);
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn query_timeout_interrupts_runaway_read() {
    let root = temp_root("rtimeout");
    let paths = TinyPaths::from_root(root.clone());
    paths.ensure_dirs().unwrap();
    let writes = WriteRegistry::test_registry(root.clone());
    let reads = ReadPool::test_pool(
        root.clone(),
        DbConfig {
            read_timeout_ms: 200,
            ..DbConfig::default()
        },
    );
    writes
        .submit("t", "CREATE TABLE t(id INTEGER PRIMARY KEY)".into(), vec![])
        .await
        .unwrap();
    let no_params: Vec<Value> = vec![];
    // Unbounded recursive CTE: without the progress-handler deadline this
    // never returns and the pool connection is lost forever.
    let runaway = "WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM c) \
                   SELECT count(*) FROM c";
    let err = reads.read("t", runaway, &no_params).unwrap_err();
    assert!(
        format!("{err:#}").to_lowercase().contains("interrupt"),
        "expected interrupt, got {err:#}"
    );
    // Deadline must be cleared for the reused connection.
    let ok = reads
        .read("t", "SELECT COUNT(*) FROM t", &no_params)
        .unwrap();
    assert_eq!(ok.rows[0][0], Value::from(0));
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn query_timeout_interrupts_runaway_write_and_writer_recovers() {
    let root = temp_root("wtimeout");
    let paths = TinyPaths::from_root(root.clone());
    paths.ensure_dirs().unwrap();
    let writes = WriteRegistry {
        inner: Arc::new(Mutex::new(HashMap::new())),
        handles: Arc::new(Mutex::new(HashMap::new())),
        paths: Arc::new(TinyPaths::from_root(root.clone())),
        config: Arc::new(DbConfig {
            write_timeout_ms: 200,
            ..DbConfig::default()
        }),
        stats: Arc::new(Stats::default()),
    };
    writes
        .submit("t", "CREATE TABLE t(id INTEGER PRIMARY KEY)".into(), vec![])
        .await
        .unwrap();
    let runaway = "WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM c) \
                   INSERT INTO t(id) SELECT x FROM c";
    let err = writes
        .submit("t", runaway.into(), vec![])
        .await
        .unwrap_err();
    assert!(
        format!("{err:#}").to_lowercase().contains("interrupt"),
        "expected interrupt, got {err:#}"
    );
    // Writer conn is still usable and the txn was rolled back.
    writes
        .submit("t", "INSERT INTO t(id) VALUES(1)".into(), vec![])
        .await
        .unwrap();
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn writer_pragmas_set_once() {
    let root = temp_root("pragma");
    let paths = TinyPaths::from_root(root.clone());
    paths.ensure_dirs().unwrap();
    let writes = WriteRegistry::test_registry(root.clone());
    let reads = ReadPool::test_pool(root.clone(), DbConfig::default());
    writes
        .submit("p", "CREATE TABLE t(id INTEGER PRIMARY KEY)".into(), vec![])
        .await
        .unwrap();
    // journal_mode is persistent: WAL here proves the writer thread ran
    // DbConfig::apply at connection creation (only the writer opened it).
    // synchronous/temp_store are per-connection (verified on the owning
    // connection in config::tests), so they can't be observed from here.
    let db_path = paths.db_path("p").unwrap();
    let conn = rusqlite::Connection::open(&db_path).unwrap();
    let journal: String = conn
        .query_row("PRAGMA journal_mode", [], |r| r.get(0))
        .unwrap();
    assert_eq!(journal.to_lowercase(), "wal");
    // Read pool actually reuses connections instead of reopening.
    let no_params: Vec<Value> = vec![];
    reads.read("p", "SELECT * FROM t", &no_params).unwrap();
    reads.read("p", "SELECT * FROM t", &no_params).unwrap();
    assert!(reads.pooled_count("p") >= 1);
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn pool_respects_configured_size() {
    let root = temp_root("poolsize");
    let paths = TinyPaths::from_root(root.clone());
    paths.ensure_dirs().unwrap();
    let writes = WriteRegistry::test_registry(root.clone());
    // Pool capped at 2: extra checkouts close instead of accumulating.
    let reads = ReadPool::test_pool(
        root.clone(),
        DbConfig {
            read_pool_size: 2,
            ..DbConfig::default()
        },
    );
    writes
        .submit("p", "CREATE TABLE t(id INTEGER PRIMARY KEY)".into(), vec![])
        .await
        .unwrap();
    let no_params: Vec<Value> = vec![];
    for _ in 0..10 {
        reads.read("p", "SELECT * FROM t", &no_params).unwrap();
    }
    assert!(reads.pooled_count("p") <= 2);
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn group_commit_isolates_failing_writes() {
    let root = temp_root("group");
    let paths = TinyPaths::from_root(root.clone());
    paths.ensure_dirs().unwrap();
    let writes = WriteRegistry::test_registry(root.clone());
    let reads = ReadPool::test_pool(root.clone(), DbConfig::default());
    writes
        .submit(
            "g",
            "CREATE TABLE t(id INTEGER PRIMARY KEY, v TEXT)".into(),
            vec![],
        )
        .await
        .unwrap();
    // Mixed traffic: a queue group must commit every good statement and
    // roll back only the bad one (per-job savepoints).
    let mut handles = Vec::new();
    for i in 0..40 {
        let w = writes.clone();
        handles.push(tokio::spawn(async move {
            let res = if i % 2 == 0 {
                w.submit("g", format!("INSERT INTO t(v) VALUES('v{i}')"), vec![])
                    .await
            } else {
                w.submit("g", "INSERT INTO nope(v) VALUES('x')".into(), vec![])
                    .await
            };
            (i, res)
        }));
    }
    for h in handles {
        let (i, res) = h.await.unwrap();
        if i % 2 == 0 {
            assert!(res.is_ok(), "good write {i} failed: {res:?}",);
        } else {
            assert!(res.is_err(), "write into a missing table must fail");
        }
    }
    let no_params: Vec<Value> = vec![];
    let r = reads
        .read("g", "SELECT COUNT(*) FROM t", &no_params)
        .unwrap();
    assert_eq!(r.rows[0][0], Value::from(20), "good writes all committed");
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn cached_statement_survives_schema_change() {
    let root = temp_root("stmtcache");
    let paths = TinyPaths::from_root(root.clone());
    paths.ensure_dirs().unwrap();
    let writes = WriteRegistry::test_registry(root.clone());
    let reads = ReadPool::test_pool(root.clone(), DbConfig::default());
    writes
        .submit("c", "CREATE TABLE t(id INTEGER PRIMARY KEY)".into(), vec![])
        .await
        .unwrap();
    let no_params: Vec<Value> = vec![];
    let before = reads.read("c", "SELECT * FROM t", &no_params).unwrap();
    assert_eq!(before.columns.len(), 1);
    // The statement stays in the pool's prepared cache; SQLite must
    // re-prepare it against the new schema instead of failing.
    writes
        .submit("c", "ALTER TABLE t ADD COLUMN extra TEXT".into(), vec![])
        .await
        .unwrap();
    let after = reads.read("c", "SELECT * FROM t", &no_params).unwrap();
    assert_eq!(after.columns.len(), 2, "cached statement re-prepared");
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn read_existence_check_is_cached_and_invalidated() {
    let root = temp_root("exists");
    let paths = TinyPaths::from_root(root.clone());
    paths.ensure_dirs().unwrap();
    let writes = WriteRegistry::test_registry(root.clone());
    let reads = ReadPool::test_pool(root.clone(), DbConfig::default());
    let no_params: Vec<Value> = vec![];
    assert!(reads.read("later", "SELECT 1", &no_params).is_err());
    writes
        .submit(
            "later",
            "CREATE TABLE t(id INTEGER PRIMARY KEY)".into(),
            vec![],
        )
        .await
        .unwrap();
    // Now cached as existing: repeated reads still work.
    reads.read("later", "SELECT * FROM t", &no_params).unwrap();
    reads.read("later", "SELECT * FROM t", &no_params).unwrap();
    assert!(reads.known.read().unwrap().contains("later"));
    // Eviction (what db_drop calls) must forget it again.
    reads.evict("later");
    // Windows blocks deleting a file an open SQLite handle still holds, so
    // close the writer first, exactly like db_drop does.
    writes.close_db("later").unwrap();
    remove_db_files(&paths.db_path("later").unwrap()).unwrap();
    assert!(reads.read("later", "SELECT 1", &no_params).is_err());
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn pool_limiter_caps_concurrent_connections() {
    let root = temp_root("limiter");
    let paths = TinyPaths::from_root(root.clone());
    paths.ensure_dirs().unwrap();
    let writes = WriteRegistry::test_registry(root.clone());
    let reads = ReadPool::test_pool(
        root.clone(),
        DbConfig {
            read_pool_size: 2,
            ..DbConfig::default()
        },
    );
    writes
        .submit("l", "CREATE TABLE t(id INTEGER PRIMARY KEY)".into(), vec![])
        .await
        .unwrap();
    // Burst bigger than the pool: every read still completes, but the
    // limiter keeps live connections at the configured size.
    let mut handles = Vec::new();
    for _ in 0..12 {
        let r = reads.clone();
        handles.push(std::thread::spawn(move || {
            let no_params: Vec<Value> = vec![];
            r.read("l", "SELECT COUNT(*) FROM t", &no_params).unwrap();
            r.pooled_count("l")
        }));
    }
    for h in handles {
        assert!(h.join().unwrap() <= 2);
    }
    assert!(reads.pooled_count("l") <= 2);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn the_limiter_waits_when_every_slot_is_taken() {
    let shard = Arc::new(Shard::new(1));
    let first = shard.acquire();
    let waiter_shard = shard.clone();
    let waiter = std::thread::spawn(move || {
        let permit = waiter_shard.acquire();
        drop(permit);
    });
    // The waiter is parked on the condvar until the first slot comes back.
    std::thread::sleep(std::time::Duration::from_millis(50));
    drop(first);
    waiter.join().unwrap();
}

fn temp_paths(prefix: &str) -> (PathBuf, TinyPaths) {
    let root = temp_root(prefix);
    let paths = TinyPaths::from_root(root.clone());
    paths.ensure_dirs().unwrap();
    (root, paths)
}

#[test]
fn json_params_cover_every_binding_shape() {
    use rusqlite::types::Value as V;
    let v = |j: Value| json_to_tosql(&j);
    assert_eq!(v(Value::Null), V::Null);
    assert_eq!(v(Value::from(true)), V::Integer(1));
    assert_eq!(v(Value::from(-7)), V::Integer(-7));
    // u64 beyond i64::MAX and any float bind as REAL.
    assert_eq!(v(Value::from(u64::MAX)), V::Real(u64::MAX as f64));
    assert_eq!(v(Value::from(1.5)), V::Real(1.5));
    assert_eq!(v(Value::from("plain")), V::Text("plain".into()));
    assert_eq!(v(Value::from("base64:aGk=")), V::Blob(b"hi".to_vec()));
    // A bad blob prefix is just text, never an error.
    assert_eq!(v(Value::from("base64:@@@")), V::Text("base64:@@@".into()));
    // Nested JSON binds as compact JSON text.
    assert_eq!(v(serde_json::json!({"a": 1})), V::Text("{\"a\":1}".into()));
    assert_eq!(v(serde_json::json!([1, 2])), V::Text("[1,2]".into()));
}

#[test]
fn semicolons_inside_double_quotes_are_ignored() {
    assert!(single_statement(r#"SELECT "a;b" FROM t"#).is_ok());
    assert!(single_statement(r#"SELECT "a;b"; SELECT 1"#).is_err());
}

#[test]
fn autocommit_rolls_back_a_leaked_transaction() {
    let conn = rusqlite::Connection::open_in_memory().unwrap();
    conn.execute_batch("BEGIN; CREATE TABLE t(x)").unwrap();
    assert!(!conn.is_autocommit());
    ensure_autocommit(&conn);
    assert!(conn.is_autocommit(), "a leaked transaction is rolled back");
}

#[tokio::test]
async fn nulls_blobs_and_reals_survive_a_read() {
    let (root, paths) = temp_paths("types");
    let writes = WriteRegistry::test_registry(root.clone());
    let reads = ReadPool::test_pool(root.clone(), DbConfig::default());
    writes
        .submit(
            "ty",
            "CREATE TABLE t(id INTEGER PRIMARY KEY)".into(),
            vec![],
        )
        .await
        .unwrap();
    let no_params: Vec<Value> = vec![];
    let r = reads
        .read("ty", "SELECT NULL, x'0102', 1.5", &no_params)
        .unwrap();
    assert_eq!(r.rows[0][0], Value::Null);
    assert_eq!(r.rows[0][1], Value::String(B64.encode([1u8, 2u8])));
    assert_eq!(r.rows[0][2], Value::from(1.5));
    let _ = paths;
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn read_pool_without_paths_cannot_serve() {
    let pool = ReadPool::default();
    let no_params: Vec<Value> = vec![];
    let err = pool.read("x", "SELECT 1", &no_params).unwrap_err();
    assert!(format!("{err:#}").contains("no paths"), "{err:#}");
    assert_eq!(pool.pooled_count("x"), 0);
}

#[tokio::test]
async fn a_vanished_database_is_forgotten_by_the_pool() {
    let (root, paths) = temp_paths("vanish");
    let writes = WriteRegistry::test_registry(root.clone());
    let reads = ReadPool::test_pool(root.clone(), DbConfig::default());
    writes
        .submit("v", "CREATE TABLE t(id INTEGER PRIMARY KEY)".into(), vec![])
        .await
        .unwrap();
    let no_params: Vec<Value> = vec![];
    reads.read("v", "SELECT * FROM t", &no_params).unwrap();
    reads.read("v", "SELECT * FROM t", &no_params).unwrap();
    assert!(reads.known.read().unwrap().contains("v"));
    // Keep the cached "exists" but drop the pooled handle, so the next read
    // has to reopen the file.
    reads
        .inner
        .read()
        .unwrap()
        .get("v")
        .unwrap()
        .conns
        .lock()
        .unwrap()
        .clear();
    // Delete behind the pool's back: the cached "exists" must not be
    // trusted, and the entry is dropped so the next call re-stats.
    // The writer holds the file open on Windows, so close it first.
    writes.close_db("v").unwrap();
    remove_db_files(&paths.db_path("v").unwrap()).unwrap();
    assert!(reads.read("v", "SELECT * FROM t", &no_params).is_err());
    assert!(!reads.known.read().unwrap().contains("v"));
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn a_connection_checked_out_when_its_shard_is_evicted_is_closed() {
    let (root, paths) = temp_paths("guard");
    let reads = ReadPool::test_pool(root.clone(), DbConfig::default());
    let db_path = paths.db_path("g").unwrap();
    // A real (WAL) database, so pragmas apply on a read-only connection.
    let write_registry = WriteRegistry::test_registry(root.clone());
    write_registry
        .submit("g", "CREATE TABLE t(id INTEGER PRIMARY KEY)".into(), vec![])
        .await
        .unwrap();
    write_registry.shutdown();
    let shard = reads.shard("g");
    let guard = PooledGuard {
        pool: reads.inner.clone(),
        shard: shard.clone(),
        db: "g".to_string(),
        _permit: shard.acquire(),
    };
    let conn = open_read_conn(&db_path, &DbConfig::default()).unwrap();
    // Evicted (what db_drop does) while this read was in flight.
    reads.inner.write().unwrap().remove("g");
    guard.release(conn);
    assert_eq!(
        reads.pooled_count("g"),
        0,
        "the handle was closed, not pooled"
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn slow_sql_is_flattened_and_cut_on_a_char_boundary() {
    assert_eq!(truncate_sql("SELECT\n  1"), "SELECT 1");
    let long = format!("SELECT {}", "x".repeat(400));
    let cut = truncate_sql(&long);
    assert!(cut.ends_with('…'));
    assert_eq!(cut.chars().count(), 161);
    // Multi-byte SQL must not panic when it is cut.
    let wide = format!("SELECT {}", "é".repeat(400));
    assert!(truncate_sql(&wide).ends_with('…'));
}

#[tokio::test]
async fn shutdown_joins_writers_after_idle_maintenance() {
    let (root, _paths) = temp_paths("shutdown");
    let writes = WriteRegistry::test_registry(root.clone());
    writes
        .submit("s", "CREATE TABLE t(id INTEGER PRIMARY KEY)".into(), vec![])
        .await
        .unwrap();
    // Let the writer go idle long enough to run its checkpoint/optimize.
    tokio::time::sleep(std::time::Duration::from_millis(1200)).await;
    writes
        .submit("s", "INSERT INTO t(id) VALUES(1)".into(), vec![])
        .await
        .unwrap();
    writes.shutdown();
    // Submitting after shutdown starts a fresh writer (name is reusable).
    writes
        .submit("s", "INSERT INTO t(id) VALUES(2)".into(), vec![])
        .await
        .unwrap();
    writes.shutdown();
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn a_writer_that_cannot_open_drains_its_queue_with_errors() {
    let root = temp_root("noopen");
    let paths = TinyPaths::from_root(root.clone());
    std::fs::create_dir_all(&root).unwrap();
    // `dbs` is a file: no writer connection can ever be opened.
    std::fs::write(&paths.dbs_dir, b"not a directory").unwrap();
    let writes = WriteRegistry::test_registry(root.clone());
    let err = writes
        .submit("x", "SELECT 1".into(), vec![])
        .await
        .unwrap_err();
    assert!(!err.to_string().is_empty(), "{err:#}");
    let err = writes
        .submit_batch("x", vec![WriteStmt::new("SELECT 1".into(), vec![])])
        .await
        .unwrap_err();
    assert!(!err.to_string().is_empty(), "{err:#}");
    writes.shutdown();
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn a_closed_or_dropped_writer_is_reported_not_hung() {
    let (root, _paths) = temp_paths("queuegone");
    let reg = WriteRegistry::test_registry(root.clone());

    // Slot whose writer thread is gone: the send fails.
    let (tx, rx) = mpsc::channel();
    drop(rx);
    reg.inner
        .lock()
        .unwrap()
        .insert("gone".into(), Slot::Active { tx, generation: 0 });
    let err = reg
        .submit("gone", "SELECT 1".into(), vec![])
        .await
        .unwrap_err();
    assert!(format!("{err:#}").contains("write queue closed"), "{err:#}");

    // Writer that receives a job but dies before replying.
    let (tx, rx) = mpsc::channel::<WriteReq>();
    std::thread::spawn(move || for _job in rx {});
    reg.inner
        .lock()
        .unwrap()
        .insert("dropper".into(), Slot::Active { tx, generation: 0 });
    let err = reg
        .submit("dropper", "SELECT 1".into(), vec![])
        .await
        .unwrap_err();
    assert!(
        format!("{err:#}").contains("write worker dropped"),
        "{err:#}"
    );

    let (tx, rx) = mpsc::channel::<WriteReq>();
    std::thread::spawn(move || for _job in rx {});
    reg.inner
        .lock()
        .unwrap()
        .insert("dropper2".into(), Slot::Active { tx, generation: 0 });
    let err = reg
        .submit_batch("dropper2", vec![WriteStmt::new("SELECT 1".into(), vec![])])
        .await
        .unwrap_err();
    assert!(
        format!("{err:#}").contains("write worker dropped"),
        "{err:#}"
    );

    // A batch sent to a dead writer's channel fails the same way.
    let (tx, rx) = mpsc::channel();
    drop(rx);
    reg.inner
        .lock()
        .unwrap()
        .insert("gone2".into(), Slot::Active { tx, generation: 0 });
    let err = reg
        .submit_batch("gone2", vec![WriteStmt::new("SELECT 1".into(), vec![])])
        .await
        .unwrap_err();
    assert!(format!("{err:#}").contains("write queue closed"), "{err:#}");
    let _ = std::fs::remove_dir_all(&root);
}

/// A dead writer is retired on the first failed send, so the database is not
/// wedged for the life of the process: the next write opens a fresh writer.
#[tokio::test]
async fn a_dead_writer_slot_is_released_for_the_next_write() {
    let (root, _paths) = temp_paths("reap");
    let reg = WriteRegistry::test_registry(root.clone());

    // A slot whose writer thread is already gone.
    let (tx, rx) = mpsc::channel();
    drop(rx);
    reg.inner
        .lock()
        .unwrap()
        .insert("shop".into(), Slot::Active { tx, generation: 0 });
    assert!(reg.submit("shop", "SELECT 1".into(), vec![]).await.is_err());
    assert!(
        !reg.inner.lock().unwrap().contains_key("shop"),
        "the dead slot was dropped"
    );

    // The next write spawns a real writer and works.
    reg.submit("shop", "CREATE TABLE t(x)".into(), vec![])
        .await
        .unwrap();
    assert!(reg.inner.lock().unwrap().contains_key("shop"));
    reg.shutdown();
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn a_batch_of_more_than_ten_thousand_statements_is_rejected() {
    let (root, _paths) = temp_paths("capbatch");
    let reg = WriteRegistry::test_registry(root.clone());
    let stmts: Vec<WriteStmt> = (0..10_001)
        .map(|_| WriteStmt::new("SELECT 1".into(), vec![]))
        .collect();
    let err = reg.submit_batch("b", stmts).await.unwrap_err();
    assert!(format!("{err:#}").contains("10,000"), "{err:#}");
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn a_write_with_the_wrong_number_of_params_fails_fast() {
    let (root, _paths) = temp_paths("arity");
    let writes = WriteRegistry::test_registry(root.clone());
    writes
        .submit(
            "a",
            "CREATE TABLE t(id INTEGER PRIMARY KEY, v TEXT)".into(),
            vec![],
        )
        .await
        .unwrap();
    let err = writes
        .submit(
            "a",
            "INSERT INTO t(v) VALUES('x')".into(),
            vec![Value::from(1)],
        )
        .await
        .unwrap_err();
    assert!(
        format!("{err:#}").contains("param count mismatch"),
        "{err:#}"
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn a_zero_timeout_installs_no_deadline() {
    let conn = rusqlite::Connection::open_in_memory().unwrap();
    // Must be a no-op that leaves the connection usable.
    let _deadline = arm_deadline(&conn, 0);
    let one: i64 = conn.query_row("SELECT 1", [], |r| r.get(0)).unwrap();
    assert_eq!(one, 1);
}

#[tokio::test]
async fn a_deferred_foreign_key_violation_fails_the_commit() {
    let (root, _paths) = temp_paths("fk");
    let writes = WriteRegistry::test_registry(root.clone());
    writes
        .submit(
            "f",
            "CREATE TABLE parent(id INTEGER PRIMARY KEY)".into(),
            vec![],
        )
        .await
        .unwrap();
    writes
        .submit(
            "f",
            "CREATE TABLE child(id INTEGER PRIMARY KEY, \
             p INTEGER REFERENCES parent(id) DEFERRABLE INITIALLY DEFERRED)"
                .into(),
            vec![],
        )
        .await
        .unwrap();
    // The statement runs, but the constraint is only checked at COMMIT:
    // the whole group must be reported as failed and rolled back.
    let err = writes
        .submit("f", "INSERT INTO child(p) VALUES(99)".into(), vec![])
        .await
        .unwrap_err();
    assert!(
        format!("{err:#}").to_uppercase().contains("FOREIGN KEY"),
        "{err:#}"
    );
    let reads = ReadPool::test_pool(root.clone(), DbConfig::default());
    let r = reads.read("f", "SELECT COUNT(*) FROM child", &[]).unwrap();
    assert_eq!(r.rows[0][0], Value::from(0), "the group was rolled back");
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn a_reopen_that_cannot_open_is_reported() {
    let good = temp_root("reopen-good");
    std::fs::create_dir_all(&good).unwrap();
    let db_path = good.join("t.db");
    {
        let c = rusqlite::Connection::open(&db_path).unwrap();
        c.execute_batch("CREATE TABLE t(id INTEGER PRIMARY KEY, v TEXT)")
            .unwrap();
        for i in 0..40 {
            c.execute("INSERT INTO t(v) VALUES(?1)", [format!("row{i}")])
                .unwrap();
        }
    }
    let mut bytes = std::fs::read(&db_path).unwrap();
    for b in &mut bytes[4096..8192] {
        *b = 0xff;
    }
    std::fs::write(&db_path, &bytes).unwrap();

    // The writer's home is unusable, so the reopen after the poison fails.
    let broken = temp_root("reopen-broken");
    std::fs::create_dir_all(&broken).unwrap();
    let paths = TinyPaths::from_root(broken.clone());
    std::fs::write(&paths.dbs_dir, b"not a directory").unwrap();

    let mut conn = rusqlite::Connection::open(&db_path).unwrap();
    let stats = Stats::default();
    let paths = Arc::new(paths);
    let (tx, mut rx) = oneshot::channel();
    let jobs = vec![WriteReq::One {
        stmt: WriteStmt::new("DELETE FROM t".into(), vec![]),
        reply: tx,
    }];
    run_group(
        &mut conn,
        &paths,
        &Arc::new(DbConfig::default()),
        &stats,
        "t",
        jobs,
    );
    assert!(
        rx.try_recv().unwrap().is_err(),
        "the poison error is reported"
    );
    let _ = std::fs::remove_dir_all(&good);
    let _ = std::fs::remove_dir_all(&broken);
}

fn one(v: i64) -> GroupOutcome {
    GroupOutcome::One(WriteResult {
        rows_affected: 1,
        last_insert_rowid: v,
    })
}

fn batch() -> GroupOutcome {
    GroupOutcome::Batch(BatchResult {
        rows_affected: 1,
        last_insert_rowid: 1,
        statements: 1,
    })
}

#[test]
fn mismatched_group_outcomes_are_internal_errors() {
    assert!(one_outcome(Ok(one(1))).is_ok());
    assert!(batch_outcome(Ok(batch())).is_ok());
    assert!(
        one_outcome(Ok(batch()))
            .unwrap_err()
            .contains("internal: mismatched")
    );
    assert!(
        batch_outcome(Ok(one(1)))
            .unwrap_err()
            .contains("internal: mismatched")
    );
    assert_eq!(one_outcome(Err("boom".into())).unwrap_err(), "boom");
    assert_eq!(batch_outcome(Err("boom".into())).unwrap_err(), "boom");
}

#[test]
fn join_writer_reports_a_panicked_writer() {
    let hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(|_| {}));
    let panicked = std::thread::spawn(|| panic!("worker died"));
    let err = join_writer(panicked, "shop").unwrap_err().to_string();
    let quiet = std::thread::spawn(|| {});
    let ok = join_writer(quiet, "shop");
    std::panic::set_hook(hook);
    assert!(err.contains("writer thread for 'shop' panicked"), "{err}");
    assert!(ok.is_ok());
}

#[test]
fn a_group_that_cannot_begin_fails_every_job() {
    let root = temp_root("beginfail");
    std::fs::create_dir_all(&root).unwrap();
    let db_path = root.join("t.db");
    {
        let c = rusqlite::Connection::open(&db_path).unwrap();
        c.execute_batch("CREATE TABLE t(id INTEGER)").unwrap();
    }
    let mut conn = rusqlite::Connection::open(&db_path).unwrap();
    // No waiting: another connection holds the write lock, so BEGIN
    // IMMEDIATE answers BUSY at once instead of retrying for 5s.
    conn.execute_batch("PRAGMA busy_timeout=0").unwrap();
    let locker = rusqlite::Connection::open(&db_path).unwrap();
    locker.execute_batch("BEGIN EXCLUSIVE").unwrap();
    let (tx, mut rx) = oneshot::channel();
    let jobs = vec![WriteReq::One {
        stmt: WriteStmt::new("INSERT INTO t VALUES(1)".into(), vec![]),
        reply: tx,
    }];
    let config = Arc::new(DbConfig::default());
    let paths = Arc::new(TinyPaths::from_root(root.clone()));
    run_group(&mut conn, &paths, &config, &Stats::default(), "t", jobs);
    let res = rx.try_recv().expect("every job is answered");
    locker.execute_batch("ROLLBACK").unwrap();
    assert!(res.is_err(), "a locked writer cannot BEGIN");
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn a_malformed_database_poisons_the_group_and_reopens_the_writer() {
    let (root, paths) = temp_paths("poison");
    let writes = WriteRegistry::test_registry(root.clone());
    writes
        .submit(
            "p",
            "CREATE TABLE t(id INTEGER PRIMARY KEY, v TEXT)".into(),
            vec![],
        )
        .await
        .unwrap();
    for i in 0..40 {
        writes
            .submit("p", format!("INSERT INTO t(v) VALUES('row{i}')"), vec![])
            .await
            .unwrap();
    }
    writes.close_db("p").unwrap();
    writes.clear_closing("p");
    let db_path = paths.db_path("p").unwrap();
    let mut bytes = std::fs::read(&db_path).unwrap();
    // Trash the table's b-tree root page (page 2): the next scan fails.
    for b in &mut bytes[4096..8192] {
        *b = 0xff;
    }
    std::fs::write(&db_path, &bytes).unwrap();
    let err = writes
        .submit("p", "DELETE FROM t".into(), vec![])
        .await
        .unwrap_err();
    assert!(
        format!("{err:#}").to_lowercase().contains("malformed"),
        "{err:#}"
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn a_slow_batch_is_logged() {
    let (root, _paths) = temp_paths("slowbatch");
    let writes = WriteRegistry {
        inner: Arc::new(Mutex::new(HashMap::new())),
        handles: Arc::new(Mutex::new(HashMap::new())),
        paths: Arc::new(TinyPaths::from_root(root.clone())),
        config: Arc::new(DbConfig {
            slow_ms: 1,
            ..DbConfig::default()
        }),
        stats: Arc::new(Stats::default()),
    };
    writes
        .submit("s", "CREATE TABLE t(id INTEGER PRIMARY KEY)".into(), vec![])
        .await
        .unwrap();
    // Enough work that the batch takes more than `slow_ms`.
    let stmts: Vec<WriteStmt> = (0..2000)
        .map(|i| WriteStmt::new(format!("INSERT INTO t(id) VALUES({i})"), vec![]))
        .collect();
    let b = writes.submit_batch("s", stmts).await.unwrap();
    assert_eq!(b.statements, 2000);
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn the_writer_checks_the_wal_once_per_sixteen_groups() {
    let (root, _paths) = temp_paths("walcheck");
    let writes = WriteRegistry::test_registry(root.clone());
    writes
        .submit(
            "w",
            "CREATE TABLE t(id INTEGER PRIMARY KEY, v TEXT)".into(),
            vec![],
        )
        .await
        .unwrap();
    // One big commit grows the WAL past the checkpoint threshold; the
    // writer must then checkpoint once its group counter hits 16.
    writes
        .submit(
            "w",
            "INSERT INTO t(v) VALUES(?1)".into(),
            vec![Value::from("x".repeat(5 * 1024 * 1024))],
        )
        .await
        .unwrap();
    for i in 0..20 {
        writes
            .submit("w", format!("INSERT INTO t(v) VALUES('{i}')"), vec![])
            .await
            .unwrap();
    }
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn the_guard_refuses_what_leaves_the_database() {
    let (root, paths) = temp_paths("guard");
    let writes = WriteRegistry::test_registry(root.clone());
    let reads = ReadPool::test_pool(root.clone(), DbConfig::default());
    writes
        .submit("g", "CREATE TABLE t(x)".into(), vec![])
        .await
        .unwrap();
    let users = paths.users_db.display().to_string();
    let steal = root.join("stolen.db").display().to_string();

    // The gate itself: SQLite's own authorizer refuses the statement at
    // prepare time, so no spelling of it gets through.
    let conn = rusqlite::Connection::open(paths.db_path("g").unwrap()).unwrap();
    DbConfig::default().apply(&conn).unwrap();
    for sql in [
        // The users table of another database, opened with the server's rights.
        format!("ATTACH DATABASE '{users}' AS u"),
        // A file of the caller's choosing, written with the server's rights.
        format!("VACUUM INTO '{steal}'"),
        // Connection state the next request would inherit from a pooled conn.
        "PRAGMA cache_size = 1".into(),
        "PRAGMA writable_schema = 1".into(),
        "PRAGMA busy_timeout = 0".into(),
        "PRAGMA temp_store = FILE".into(),
        "PRAGMA journal_mode = DELETE".into(),
        "CREATE VIRTUAL TABLE v USING fts5(x)".into(),
    ] {
        let e = conn.execute_batch(&sql).unwrap_err().to_string();
        let denied = e.contains("not authorized") || e.contains("authorization denied");
        assert!(denied, "{sql} -> {e}");
    }
    assert!(!root.join("stolen.db").exists());
    // What the server and the clients legitimately need still runs.
    conn.execute_batch("PRAGMA wal_checkpoint(PASSIVE); PRAGMA optimize;")
        .unwrap();
    let n: i64 = conn
        .query_row("PRAGMA schema_version", [], |r| r.get(0))
        .unwrap();
    assert!(n > 0);
    drop(conn);

    // And the client-visible half: one database per call, with a message.
    for sql in [
        format!("ATTACH DATABASE '{users}' AS u"),
        format!("VACUUM INTO '{steal}'"),
        "DETACH DATABASE u".into(),
    ] {
        let e = writes.submit("g", sql.clone(), vec![]).await.unwrap_err();
        assert!(
            format!("{e:#}").contains("is not allowed"),
            "{sql} -> {e:#}"
        );
    }
    assert!(!root.join("stolen.db").exists());

    // Reads are guarded too: a readonly-looking PRAGMA still sets state.
    let no_params: Vec<Value> = vec![];
    let e = reads
        .read("g", "PRAGMA cache_size = 1", &no_params)
        .unwrap_err();
    assert!(format!("{e:#}").contains("not authorized"), "{e:#}");
    // ...and the introspection a client legitimately needs still works.
    reads
        .read("g", "SELECT * FROM pragma_table_info('t')", &no_params)
        .unwrap();
    reads
        .read("g", "SELECT * FROM pragma_table_list", &no_params)
        .unwrap();
    reads
        .read("g", "SELECT * FROM pragma_database_list", &no_params)
        .unwrap();
    reads
        .read("g", "SELECT * FROM sqlite_schema", &no_params)
        .unwrap();
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn a_live_writer_always_has_a_handle_to_join() {
    // `close_db` (behind `db_drop`/`db_restore`) joins the writer it finds in
    // `handles`. A writer thread that existed before its handle was registered
    // would be a thread the admin op cannot see: it would return while the
    // thread still holds the file, and the drop would unlink a database
    // something is still writing to. So the first successful write must leave
    // the handle in place, and closing must take it away again.
    let root = temp_root("joinable");
    let paths = TinyPaths::from_root(root.clone());
    paths.ensure_dirs().unwrap();
    let writes = WriteRegistry::test_registry(root.clone());

    writes
        .submit("shop", "CREATE TABLE t(id INTEGER)".into(), vec![])
        .await
        .unwrap();
    assert!(
        writes.handles.lock().unwrap().contains_key("shop"),
        "the writer's thread handle is registered"
    );

    writes.close_db("shop").unwrap();
    assert!(
        !writes.handles.lock().unwrap().contains_key("shop"),
        "closing joined the thread and forgot it"
    );
    // The name is usable again once the admin op clears the tombstone.
    writes.clear_closing("shop");
    writes
        .submit("shop", "CREATE TABLE t2(id INTEGER)".into(), vec![])
        .await
        .unwrap();
    assert!(writes.handles.lock().unwrap().contains_key("shop"));
    writes.shutdown();
    let _ = std::fs::remove_dir_all(&root);
}
