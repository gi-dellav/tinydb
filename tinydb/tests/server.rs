//! Tests moved out of `tinydb::server`.

use tinydb::server::{
    Session, is_clean_disconnect, read_line_capped, require_admin, resolve, run_blocking,
    visible_databases,
};
use tinydb::throttle::LoginThrottle;
use tinydb::users::Role;
use tinydb_proto_lib::{Request, Response};
use tokio::io::BufReader;

fn request(op: &str) -> Request {
    serde_json::from_value(serde_json::json!({"id": 7, "op": op})).unwrap()
}

fn session(role: Option<Role>) -> Session {
    Session {
        username: role.map(|_| "u".to_string()),
        role,
    }
}

#[test]
fn db_list_hides_what_the_caller_cannot_open() {
    let names = vec![
        "#users".to_string(),
        "~shared".to_string(),
        "shop".to_string(),
    ];
    // Admin sees everything.
    assert_eq!(
        visible_databases(names.clone(), Role::Admin),
        vec!["#users", "~shared", "shop"]
    );
    // Standard users see the read-only and public databases, not `#...`.
    assert_eq!(
        visible_databases(names, Role::Standard),
        vec!["~shared", "shop"]
    );
}

#[test]
fn admin_gate_requires_admin() {
    let req = request("db_create");
    assert!(require_admin(&req, &session(Some(Role::Admin))).is_ok());
    let denied = require_admin(&req, &session(Some(Role::Standard))).unwrap_err();
    assert!(!denied.ok);
    assert!(denied.error.unwrap().contains("Admin-only"));
    let anon = require_admin(&req, &session(None)).unwrap_err();
    assert!(anon.error.unwrap().contains("not authenticated"));
}

#[tokio::test]
async fn read_line_capped_frames_lines() {
    let data: &[u8] = b"abc\ndef\n\n";
    let mut r = BufReader::new(data);
    let mut buf = Vec::new();
    assert_eq!(
        read_line_capped(&mut r, &mut buf, 16)
            .await
            .unwrap()
            .as_deref(),
        Some("abc")
    );
    assert_eq!(
        read_line_capped(&mut r, &mut buf, 16)
            .await
            .unwrap()
            .as_deref(),
        Some("def")
    );
    // A bare newline is a (empty) line, not EOF: keepalives stay legal.
    assert_eq!(
        read_line_capped(&mut r, &mut buf, 16)
            .await
            .unwrap()
            .as_deref(),
        Some("")
    );
    assert_eq!(read_line_capped(&mut r, &mut buf, 16).await.unwrap(), None);
}

#[test]
fn clean_disconnect_detects_unexpected_eof() {
    let io = std::io::Error::from(std::io::ErrorKind::UnexpectedEof);
    let wrapped = anyhow::Error::new(io).context("while reading");
    assert!(is_clean_disconnect(&wrapped));
    let other = anyhow::anyhow!("some other failure");
    assert!(!is_clean_disconnect(&other));
}

#[tokio::test]
async fn read_line_capped_frames_lines_split_over_chunks() {
    // A tiny buffer forces `fill_buf` to hand back partial chunks, so one
    // logical line is assembled from several reads.
    let data: &[u8] = b"hello world\nnext\n";
    let mut r = BufReader::with_capacity(3, data);
    let mut buf = Vec::new();
    assert_eq!(
        read_line_capped(&mut r, &mut buf, 64)
            .await
            .unwrap()
            .as_deref(),
        Some("hello world")
    );
    assert_eq!(
        read_line_capped(&mut r, &mut buf, 64)
            .await
            .unwrap()
            .as_deref(),
        Some("next")
    );
    assert_eq!(read_line_capped(&mut r, &mut buf, 64).await.unwrap(), None);
}

#[tokio::test]
async fn read_line_capped_rejects_non_utf8() {
    let data: &[u8] = b"\xff\xfe\n";
    let mut r = BufReader::new(data);
    let mut buf = Vec::new();
    let err = read_line_capped(&mut r, &mut buf, 64).await.unwrap_err();
    assert!(err.to_string().contains("UTF-8"), "{err}");
}

#[tokio::test]
async fn a_panicked_worker_becomes_an_error_response() {
    let hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(|_| {}));
    let res = run_blocking("read", 5, || -> anyhow::Result<()> { panic!("boom") }).await;
    std::panic::set_hook(hook);
    let resp = resolve(5, res, |()| Response::ok(5));
    assert!(!resp.ok);
    assert!(resp.error.unwrap().contains("read task failed"));
    // The two ordinary outcomes: op error and op success.
    let resp = resolve(5, Ok(Err(anyhow::anyhow!("nope"))), |()| Response::ok(5));
    assert_eq!(resp.error.as_deref(), Some("nope"));
    let resp = resolve(5, Ok(Ok(())), |()| Response::ok(5));
    assert!(resp.ok);
}

#[tokio::test]
async fn read_line_capped_enforces_limit() {
    let data: &[u8] = b"0123456789012345678901234567890\n";
    let mut r = BufReader::new(data);
    let mut buf = Vec::new();
    assert!(read_line_capped(&mut r, &mut buf, 8).await.is_err());
    // Nothing past the cap is ever buffered, so memory stays bounded.
    assert!(buf.len() <= 8, "buffered {} bytes", buf.len());
}

// -----------------------------------------------------------------------
// Failed-login throttling
// -----------------------------------------------------------------------

#[test]
fn throttle_allows_typos_then_backs_off_exponentially() {
    let t = LoginThrottle::with_limits(
        3,
        std::time::Duration::from_secs(1),
        std::time::Duration::from_secs(60),
    );
    let t0 = std::time::Instant::now();

    // The free attempts never block.
    for _ in 0..3 {
        t.failure_at("alice", t0);
        assert_eq!(t.check_at("alice", t0), None);
    }
    // 4th failure: 1s. 5th: 2s. 6th: 4s — measured from the failure instant.
    t.failure_at("alice", t0);
    assert_eq!(
        t.check_at("alice", t0),
        Some(std::time::Duration::from_secs(1))
    );
    t.failure_at("alice", t0);
    assert_eq!(
        t.check_at("alice", t0),
        Some(std::time::Duration::from_secs(2))
    );
    t.failure_at("alice", t0);
    assert_eq!(
        t.check_at("alice", t0),
        Some(std::time::Duration::from_secs(4))
    );

    // The wait expires on its own, and other names are unaffected.
    assert_eq!(
        t.check_at("alice", t0 + std::time::Duration::from_secs(4)),
        None
    );
    assert_eq!(t.check_at("bob", t0), None);
}

#[test]
fn throttle_caps_the_wait_and_clears_on_success() {
    let cap = std::time::Duration::from_secs(30);
    // No free attempts, so every failure is measured from the first.
    let t = LoginThrottle::with_limits(0, std::time::Duration::from_secs(1), cap);
    let t0 = std::time::Instant::now();
    for i in 0..40 {
        t.failure_at("alice", t0);
        let wait = t.check_at("alice", t0).expect("throttled");
        assert_eq!(
            wait,
            cap.min(std::time::Duration::from_secs(1) * (1u32 << i.min(5))),
            "attempt {i}"
        );
        assert!(wait <= cap);
    }
    t.success("alice");
    assert_eq!(t.check_at("alice", t0), None);
    assert!(t.is_empty());
}

#[test]
fn throttle_forgets_idle_names_so_it_stays_bounded() {
    let t = LoginThrottle::with_limits(
        1,
        std::time::Duration::from_secs(1),
        std::time::Duration::from_secs(10),
    );
    let t0 = std::time::Instant::now();
    for n in 0..100 {
        t.failure_at(&format!("u{n}"), t0);
    }
    assert_eq!(t.len(), 100);
    // Past the idle window every name is dropped...
    t.failure_at("late", t0 + std::time::Duration::from_secs(11));
    assert_eq!(t.len(), 1);
    // ...including the counter, so a returning name starts clean.
    assert_eq!(
        t.check_at("u0", t0 + std::time::Duration::from_secs(11)),
        None
    );
}

// -----------------------------------------------------------------------
// End to end over TLS: a real listener, a real handshake, real SQLite.
// -----------------------------------------------------------------------

#[cfg(feature = "backup")]
mod e2e {
    use super::*;
    use std::net::SocketAddr;
    use std::path::PathBuf;
    use std::sync::Arc;

    use tinydb::backup::BackupStore;
    use tinydb::config::{BackupConfig, DbConfig};
    use tinydb::db::{ReadPool, WriteRegistry};
    use tinydb::dbadmin::DbAdmin;
    use tinydb::paths::TinyPaths;
    use tinydb::server::{ServerState, serve};
    use tinydb::stats::Stats;
    use tinydb::throttle::LoginThrottle;
    use tinydb::users;
    use tinydb_proto_lib::{
        OP_DB_BACKUP, OP_DB_BACKUP_DELETE, OP_DB_BACKUPS, OP_DB_CREATE, OP_DB_DROP, OP_DB_LIST,
        OP_DB_RESTORE, OP_LOGIN, OP_PASSWD, OP_READ, OP_STATS, OP_WRITE, OP_WRITE_BATCH,
        encode_request,
    };
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, ReadHalf, WriteHalf};
    use tokio::net::TcpStream;
    use tokio_rustls::TlsConnector;
    use tokio_rustls::client::TlsStream as ClientTls;

    // -----------------------------------------------------------------------
    // End to end over TLS: a real listener, a real handshake, real SQLite.
    // -----------------------------------------------------------------------

    struct Harness {
        root: PathBuf,
        paths: Arc<TinyPaths>,
        writes: WriteRegistry,
        addr: SocketAddr,
        shutdown: tokio::sync::watch::Sender<bool>,
        server: tokio::task::JoinHandle<anyhow::Result<()>>,
        cert_pem: Vec<u8>,
    }

    impl Harness {
        async fn start(config: DbConfig) -> Self {
            let root = std::env::temp_dir().join(format!(
                "tinydb-server-{}-{}",
                std::process::id(),
                rand::random::<u64>()
            ));
            let _ = std::fs::remove_dir_all(&root);
            let paths = TinyPaths::from_root(root.clone());
            paths.ensure_dirs().unwrap();
            let config = Arc::new(config);
            users::create_user_direct(&paths.users_db, &config, "root", "password", Role::Admin)
                .unwrap();
            users::create_user_direct(&paths.users_db, &config, "bob", "password", Role::Standard)
                .unwrap();
            let acceptor =
                tinydb::tls::acceptor(tinydb::tls::load_or_generate(&paths, false).unwrap());
            let cert_pem = std::fs::read(&paths.cert_file).unwrap();
            let paths = Arc::new(paths);
            let stats = Arc::new(Stats::default());
            let writes = WriteRegistry::new(paths.clone(), config.clone(), stats.clone());
            let reads = ReadPool::new(paths.clone(), config.clone(), stats.clone());
            let admin = DbAdmin::new(paths.clone(), config.clone(), writes.clone(), reads.clone())
                .with_backups(Arc::new(BackupStore::new(
                    paths.clone(),
                    Arc::new(BackupConfig::default()),
                )));
            let state = ServerState {
                paths: paths.clone(),
                writes: writes.clone(),
                reads,
                stats,
                config: config.clone(),
                admin: Arc::new(admin),
                login_throttle: Arc::new(LoginThrottle::default()),
            };
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let (shutdown, shutdown_rx) = tokio::sync::watch::channel(false);
            let server = tokio::spawn(serve(listener, acceptor, state, shutdown_rx));
            Self {
                root,
                paths,
                writes,
                addr,
                shutdown,
                server,
                cert_pem,
            }
        }

        /// Stop the listener and wait for every connection to drain.
        async fn stop(self) {
            let _ = self.shutdown.send(true);
            tokio::time::timeout(std::time::Duration::from_secs(10), self.server)
                .await
                .expect("server drains within the grace period")
                .expect("server task never panics")
                .expect("serve exits cleanly");
            self.writes.shutdown();
            let _ = std::fs::remove_dir_all(&self.root);
        }

        fn client_config(&self) -> Arc<rustls::ClientConfig> {
            let mut roots = rustls::RootCertStore::empty();
            for cert in rustls_pemfile::certs(&mut self.cert_pem.as_slice()) {
                roots.add(cert.unwrap()).unwrap();
            }
            Arc::new(
                rustls::ClientConfig::builder()
                    .with_root_certificates(roots)
                    .with_no_client_auth(),
            )
        }

        async fn connect(&self) -> Client {
            let tcp = TcpStream::connect(self.addr).await.unwrap();
            let name = rustls_pki_types::ServerName::try_from("tinydb").unwrap();
            let tls = TlsConnector::from(self.client_config())
                .connect(name, tcp)
                .await
                .expect("TLS handshake");
            let (reader, writer) = tokio::io::split(tls);
            Client {
                reader: BufReader::new(reader),
                writer,
                next_id: 0,
            }
        }
    }

    struct Client {
        reader: BufReader<ReadHalf<ClientTls<TcpStream>>>,
        writer: WriteHalf<ClientTls<TcpStream>>,
        next_id: u64,
    }

    impl Client {
        async fn send(&mut self, mut req: Request) -> Response {
            self.next_id += 1;
            req.id = self.next_id;
            self.writer
                .write_all(encode_request(&req).unwrap().as_bytes())
                .await
                .unwrap();
            self.read().await
        }

        async fn read(&mut self) -> Response {
            let mut line = String::new();
            let n = self.reader.read_line(&mut line).await.unwrap();
            assert!(n > 0, "server closed the connection");
            serde_json::from_str(line.trim_end()).unwrap()
        }

        /// Send a raw frame, bypassing `Request` (used for malformed input).
        async fn send_raw(&mut self, raw: &[u8]) {
            self.writer.write_all(raw).await.unwrap();
        }
    }

    fn req(op: &str) -> Request {
        Request::new(op)
    }

    fn login(name: &str, pw: &str) -> Request {
        let mut r = req(OP_LOGIN);
        r.username = Some(name.to_string());
        r.password = Some(pw.to_string());
        r
    }

    fn db_req(op: &str, db: &str) -> Request {
        let mut r = req(op);
        r.db = Some(db.to_string());
        r
    }

    fn read_req(db: &str, sql: &str) -> Request {
        let mut r = db_req(OP_READ, db);
        r.sql = Some(sql.to_string());
        r
    }

    fn write_req(db: &str, sql: &str) -> Request {
        let mut r = db_req(OP_WRITE, db);
        r.sql = Some(sql.to_string());
        r
    }

    fn err_text(resp: &Response) -> String {
        assert!(!resp.ok, "expected an error response, got {resp:?}");
        resp.error.clone().unwrap_or_default()
    }

    #[tokio::test]
    async fn every_op_answers_over_tls() {
        let h = Harness::start(DbConfig::default()).await;
        let mut c = h.connect().await;

        // Unauthenticated calls are refused, including every admin gate.
        for op in [
            OP_STATS,
            OP_READ,
            OP_WRITE,
            OP_WRITE_BATCH,
            OP_DB_LIST,
            OP_DB_CREATE,
            OP_DB_DROP,
            OP_DB_BACKUP,
            OP_DB_BACKUPS,
            OP_DB_BACKUP_DELETE,
            OP_DB_RESTORE,
            OP_PASSWD,
        ] {
            assert!(
                err_text(&c.send(req(op)).await).contains("not authenticated"),
                "{op} must be refused before login"
            );
        }

        // Login needs both fields, and wrong credentials are just wrong.
        let mut half = req(OP_LOGIN);
        half.username = Some("root".to_string());
        assert!(err_text(&c.send(half).await).contains("requires username and password"));
        assert!(err_text(&c.send(login("root", "nope")).await).contains("invalid credentials"));
        assert!(
            err_text(&c.send(login("ghost", "password")).await).contains("invalid credentials")
        );
        let ok = c.send(login("root", "password")).await;
        assert!(ok.ok);
        assert_eq!(ok.role.as_deref(), Some("Admin"));

        // stats
        let stats = c.send(req(OP_STATS)).await;
        assert!(stats.ok);
        assert!(stats.stats.unwrap()["reads"].is_object());

        // db_list / db_create / db_drop
        let list = c.send(req(OP_DB_LIST)).await;
        assert_eq!(list.databases.unwrap(), vec!["#users".to_string()]);
        assert!(err_text(&c.send(req(OP_DB_CREATE)).await).contains("requires db"));
        assert!(c.send(db_req(OP_DB_CREATE, "shop")).await.ok);
        assert!(err_text(&c.send(db_req(OP_DB_CREATE, "shop")).await).contains("already exists"));
        assert!(err_text(&c.send(db_req(OP_DB_CREATE, "#users")).await).contains("reserved"));
        assert_eq!(
            c.send(req(OP_DB_LIST)).await.databases.unwrap(),
            vec!["#users".to_string(), "shop".to_string()]
        );

        // writes, batches and reads
        assert!(err_text(&c.send(db_req(OP_WRITE, "shop")).await).contains("requires sql"));
        assert!(
            err_text(&c.send(write_req("bad/name", "CREATE TABLE t(x)")).await).contains("invalid")
        );
        let created = c
            .send(write_req(
                "shop",
                "CREATE TABLE t(id INTEGER PRIMARY KEY, v TEXT)",
            ))
            .await;
        assert!(created.ok);
        let mut batch = db_req(OP_WRITE_BATCH, "shop");
        batch.sqls = Some(vec![
            "INSERT INTO t(v) VALUES('a')".to_string(),
            "INSERT INTO t(v) VALUES('b')".to_string(),
        ]);
        let batched = c.send(batch).await;
        assert!(batched.ok);
        assert_eq!(batched.statements, Some(2));
        assert!(err_text(&c.send(db_req(OP_WRITE_BATCH, "shop")).await).contains("requires sqls"));
        let mut empty_batch = db_req(OP_WRITE_BATCH, "shop");
        empty_batch.sqls = Some(vec![]);
        assert!(err_text(&c.send(empty_batch).await).contains("at least one statement"));
        assert!(
            err_text(
                &c.send(write_req("shop", "INSERT INTO nope(v) VALUES(1)"))
                    .await
            )
            .contains("no such table")
        );
        let mut broken_batch = db_req(OP_WRITE_BATCH, "shop");
        broken_batch.sqls = Some(vec!["INSERT INTO nope(v) VALUES(1)".to_string()]);
        assert!(!c.send(broken_batch).await.ok);

        assert!(err_text(&c.send(db_req(OP_READ, "shop")).await).contains("requires sql"));
        assert!(err_text(&c.send(db_req(OP_READ, "")).await).contains("missing db"));
        assert!(
            err_text(&c.send(read_req("shop", "SELECT * FROM nope")).await).contains("prepare")
        );
        let rows = c
            .send(read_req("shop", "SELECT id, v FROM t ORDER BY id"))
            .await;
        assert!(rows.ok);
        assert_eq!(rows.row_count, Some(2));
        assert_eq!(
            rows.columns.unwrap(),
            vec!["id".to_string(), "v".to_string()]
        );
        assert!(err_text(&c.send(read_req("bad/name", "SELECT 1")).await).contains("invalid"));

        // snapshots
        let snap = c.send(db_req(OP_DB_BACKUP, "shop")).await;
        assert!(snap.ok);
        let snap_id = snap.backup.unwrap().id;
        assert!(err_text(&c.send(req(OP_DB_BACKUP)).await).contains("requires db"));
        assert!(err_text(&c.send(db_req(OP_DB_BACKUP, "ghost")).await).contains("does not exist"));
        let all = c.send(req(OP_DB_BACKUPS)).await;
        assert_eq!(all.backups.unwrap().len(), 1);
        let only = c.send(db_req(OP_DB_BACKUPS, "shop")).await;
        assert_eq!(only.backups.unwrap().len(), 1);
        assert!(err_text(&c.send(db_req(OP_DB_BACKUPS, "bad/name")).await).contains("invalid"));

        assert!(err_text(&c.send(req(OP_DB_BACKUP_DELETE)).await).contains("requires db"));
        assert!(err_text(&c.send(db_req(OP_DB_BACKUP_DELETE, "shop")).await).contains("backup id"));
        let mut bad_delete = db_req(OP_DB_BACKUP_DELETE, "shop");
        bad_delete.backup = Some("nope".to_string());
        assert!(err_text(&c.send(bad_delete).await).contains("no backup"));
        let mut delete = db_req(OP_DB_BACKUP_DELETE, "shop");
        delete.backup = Some(snap_id.clone());
        assert!(c.send(delete).await.ok);

        // restore needs a real snapshot
        assert!(err_text(&c.send(req(OP_DB_RESTORE)).await).contains("requires db"));
        let mut no_id = db_req(OP_DB_RESTORE, "shop");
        assert!(err_text(&c.send(no_id.clone()).await).contains("backup id"));
        no_id.backup = Some("nope".to_string());
        assert!(err_text(&c.send(no_id).await).contains("no backup"));
        let snap2 = c.send(db_req(OP_DB_BACKUP, "shop")).await;
        let snap2 = snap2.backup.unwrap().id;
        let mut restore = db_req(OP_DB_RESTORE, "shop");
        restore.backup = Some(snap2);
        let restored = c.send(restore).await;
        assert!(restored.ok);
        assert!(
            restored.backup.is_some(),
            "the pre-restore snapshot is returned"
        );

        // drop
        assert!(err_text(&c.send(req(OP_DB_DROP)).await).contains("requires db"));
        assert!(err_text(&c.send(db_req(OP_DB_DROP, "ghost")).await).contains("does not exist"));
        assert!(c.send(db_req(OP_DB_DROP, "shop")).await.ok);

        // unknown op and malformed frames stay in-protocol
        assert!(err_text(&c.send(req("nope")).await).contains("unknown op"));
        c.send_raw(b"this is not json\n").await;
        assert!(err_text(&c.read().await).contains("invalid request"));
        // A bare keepalive newline is ignored, the connection keeps working.
        c.send_raw(b"\n").await;
        assert!(c.send(req(OP_STATS)).await.ok);

        h.stop().await;
    }

    #[tokio::test]
    async fn standard_users_are_bound_by_the_access_matrix() {
        let h = Harness::start(DbConfig::default()).await;
        let mut admin = h.connect().await;
        assert!(admin.send(login("root", "password")).await.ok);
        assert!(admin.send(db_req(OP_DB_CREATE, "~shared")).await.ok);
        assert!(admin.send(db_req(OP_DB_CREATE, "shop")).await.ok);
        assert!(
            admin
                .send(write_req(
                    "~shared",
                    "CREATE TABLE t(id INTEGER PRIMARY KEY)"
                ))
                .await
                .ok
        );

        let mut bob = h.connect().await;
        let logged = bob.send(login("bob", "password")).await;
        assert_eq!(logged.role.as_deref(), Some("Standard"));
        // Only the databases bob may open are advertised.
        assert_eq!(
            bob.send(req(OP_DB_LIST)).await.databases.unwrap(),
            vec!["shop".to_string(), "~shared".to_string()]
        );
        // Read-only databases accept reads and refuse writes.
        assert!(bob.send(read_req("~shared", "SELECT * FROM t")).await.ok);
        assert!(
            err_text(
                &bob.send(write_req("~shared", "INSERT INTO t DEFAULT VALUES"))
                    .await
            )
            .contains("readonly")
        );
        let mut batch = db_req(OP_WRITE_BATCH, "~shared");
        batch.sqls = Some(vec!["INSERT INTO t DEFAULT VALUES".to_string()]);
        assert!(err_text(&bob.send(batch).await).contains("readonly"));
        // `#...` names are admin-only.
        assert!(err_text(&bob.send(read_req("#users", "SELECT 1")).await).contains("admin-only"));
        assert!(
            err_text(&bob.send(write_req("#users", "DELETE FROM users")).await)
                .contains("admin-only")
        );
        assert!(err_text(&bob.send(db_req(OP_DB_CREATE, "x")).await).contains("Admin-only"));
        h.stop().await;
    }

    /// Creating a database is the Admin-only `db_create`; a Standard account
    /// must not get one for free by writing to a name that does not exist.
    #[tokio::test]
    async fn only_admin_can_create_a_database_implicitly() {
        let h = Harness::start(DbConfig::default()).await;
        let mut admin = h.connect().await;
        assert!(admin.send(login("root", "password")).await.ok);
        assert!(admin.send(db_req(OP_DB_CREATE, "shop")).await.ok);

        let mut bob = h.connect().await;
        assert!(bob.send(login("bob", "password")).await.ok);
        let err = err_text(&bob.send(write_req("ghost", "CREATE TABLE t(x)")).await);
        assert!(err.contains("does not exist"), "{err}");
        assert!(!h.paths.db_path("ghost").unwrap().exists());
        let mut batch = db_req(OP_WRITE_BATCH, "ghost");
        batch.sqls = Some(vec!["CREATE TABLE t(x)".to_string()]);
        assert!(err_text(&bob.send(batch).await).contains("does not exist"));

        // An existing database is still writable, and an Admin may still mint
        // one by writing, as before.
        assert!(bob.send(write_req("shop", "CREATE TABLE t(x)")).await.ok);
        assert!(admin.send(write_req("fresh", "CREATE TABLE t(x)")).await.ok);
        h.stop().await;
    }

    #[tokio::test]
    async fn oversized_frames_are_cut_off_and_bad_handshakes_are_survived() {
        let h = Harness::start(DbConfig {
            max_line_bytes: 1024,
            ..DbConfig::default()
        })
        .await;
        let mut c = h.connect().await;
        assert!(c.send(login("root", "password")).await.ok);
        // One over-long line: the connection is closed instead of buffered.
        c.send_raw(&[b'x'; 2048]).await;
        c.send_raw(b"\n").await;
        let mut line = String::new();
        // No TLS close_notify on an aborted request: a bare EOF or a reset.
        let n = c.reader.read_line(&mut line).await.unwrap_or(0);
        assert_eq!(n, 0, "the server closed the over-buffered connection");

        // A peer that speaks nonsense instead of TLS is dropped, and the
        // listener keeps serving.
        let mut junk = TcpStream::connect(h.addr).await.unwrap();
        junk.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
        drop(junk);
        // A peer that connects and says nothing holds no permit forever.
        let silent = TcpStream::connect(h.addr).await.unwrap();
        let mut fresh = h.connect().await;
        assert!(fresh.send(login("root", "password")).await.ok);
        drop(silent);
        fresh.send_raw(b"\n").await;
        assert!(fresh.send(req(OP_STATS)).await.ok);
        h.stop().await;
    }

    #[tokio::test]
    async fn max_conns_refuses_extra_connections() {
        let h = Harness::start(DbConfig {
            max_conns: 1,
            ..DbConfig::default()
        })
        .await;
        let mut first = h.connect().await;
        assert!(first.send(login("root", "password")).await.ok);
        // The permit is held for the whole connection: this one is refused.
        let extra = TcpStream::connect(h.addr).await.unwrap();
        let seen = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let mut buf = [0u8; 64];
            extra.readable().await.unwrap();
            // Closed (0 bytes), reset (error) or served (>0) — never queued.
            extra.try_read(&mut buf).unwrap_or(0)
        })
        .await
        .expect("the refused connection is closed promptly");
        assert_eq!(seen, 0, "the extra connection is closed, not served");
        assert!(first.send(req(OP_STATS)).await.ok);
        h.stop().await;
    }

    /// A peer that connects and then says nothing must not pin a permit: with
    /// `max_conns = 1` the handshake timeout has to hand it back.
    #[tokio::test]
    async fn a_silent_peer_gives_its_permit_back() {
        let h = Harness::start(DbConfig {
            max_conns: 1,
            handshake_timeout_ms: 300,
            ..DbConfig::default()
        })
        .await;
        // The silent peer takes the only permit and never starts a handshake.
        let _silent = TcpStream::connect(h.addr).await.unwrap();
        // Give the listener a moment to accept and hand out the permit.
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        // Past the handshake timeout the permit is free again, so a real client
        // is served. Poll instead of sleeping a fixed time: the exact instant
        // the permit comes back is the server's business.
        let mut served = None;
        for _ in 0..40 {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            let tcp = TcpStream::connect(h.addr).await.unwrap();
            let name = rustls_pki_types::ServerName::try_from("tinydb").unwrap();
            if let Ok(tls) = TlsConnector::from(h.client_config())
                .connect(name, tcp)
                .await
            {
                let (reader, writer) = tokio::io::split(tls);
                served = Some(Client {
                    reader: BufReader::new(reader),
                    writer,
                    next_id: 0,
                });
                break;
            }
        }
        let mut c = served.expect("the permit came back after the handshake timeout");
        assert!(c.send(login("root", "password")).await.ok);
        h.stop().await;
    }

    /// An unauthenticated connection is closed once `auth_timeout_ms` passes,
    /// and an authenticated one is left alone: a logged-in client may idle.
    #[tokio::test]
    async fn only_unauthenticated_connections_time_out() {
        let h = Harness::start(DbConfig {
            auth_timeout_ms: 300,
            ..DbConfig::default()
        })
        .await;

        // A handshake, then silence: the server closes the connection.
        let mut idle = h.connect().await;
        let closed = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let mut line = String::new();
            idle.reader.read_line(&mut line).await.unwrap_or(0)
        })
        .await
        .expect("the unauthenticated connection is closed");
        assert_eq!(closed, 0);

        // Logged in first: the same silence is fine.
        let mut c = h.connect().await;
        assert!(c.send(login("root", "password")).await.ok);
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        c.send_raw(b"\n").await;
        assert!(c.send(req(OP_STATS)).await.ok);
        h.stop().await;
    }

    #[tokio::test]
    async fn repeated_bad_logins_are_throttled_then_forgiven() {
        let h = Harness::start(DbConfig::default()).await;
        let mut c = h.connect().await;
        // The free attempts are ordinary rejections...
        for _ in 0..4 {
            assert!(err_text(&c.send(login("root", "nope")).await).contains("invalid credentials"));
        }
        // ...and the next call is refused before argon2 runs, right password or not.
        let msg = err_text(&c.send(login("root", "password")).await);
        assert!(msg.contains("too many failed logins"), "{msg}");
        // The wait expires on its own; a good login then clears the counter.
        tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
        assert!(c.send(login("root", "password")).await.ok);
        assert!(c.send(req(OP_STATS)).await.ok);
        h.stop().await;
    }

    #[tokio::test]
    async fn shutdown_drains_an_idle_connection_and_a_bare_handshake() {
        let h = Harness::start(DbConfig::default()).await;
        let mut c = h.connect().await;
        assert!(c.send(login("root", "password")).await.ok);
        // A second peer that opens a socket but never starts the handshake.
        let _silent = TcpStream::connect(h.addr).await.unwrap();
        // Give the listener a moment to accept both before shutting down.
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        h.stop().await;
        // Both connections were closed by the shutdown, not by a timeout.
        let mut line = String::new();
        assert_eq!(c.reader.read_line(&mut line).await.unwrap_or(0), 0);
        let _ = h.paths;
    }

    fn passwd(target: Option<&str>, current: Option<&str>, new: &str) -> Request {
        let mut r = req(OP_PASSWD);
        r.username = target.map(str::to_string);
        r.password = current.map(str::to_string);
        r.new_password = Some(new.to_string());
        r
    }

    #[tokio::test]
    async fn a_standard_account_changes_its_own_password() {
        let h = Harness::start(DbConfig::default()).await;
        let mut c = h.connect().await;
        assert!(c.send(login("bob", "password")).await.ok);

        // The current password is required, checked, and the new one is long
        // enough to be worth storing.
        let msg = err_text(&c.send(passwd(None, None, "another-password")).await);
        assert!(msg.contains("the current one"), "{msg}");
        let msg = err_text(
            &c.send(passwd(None, Some("wrong"), "another-password"))
                .await,
        );
        assert!(msg.contains("invalid credentials"), "{msg}");
        let msg = err_text(&c.send(passwd(None, Some("password"), "short")).await);
        assert!(msg.contains("at least 8"), "{msg}");

        // #users stays Admin-only for everyone else: passwd is the one way a
        // Standard account may write there.
        let msg = err_text(
            &c.send(write_req(
                "#users",
                "DELETE FROM users WHERE username = 'bob'",
            ))
            .await,
        );
        assert!(msg.contains("admin-only"), "{msg}");

        assert!(
            c.send(passwd(None, Some("password"), "another-password"))
                .await
                .ok
        );
        assert!(err_text(&c.send(login("bob", "password")).await).contains("invalid credentials"));
        assert!(c.send(login("bob", "another-password")).await.ok);

        // Another user's password is out of reach, even with the right own one.
        let msg = err_text(
            &c.send(passwd(Some("root"), Some("another-password"), "hijack-pw"))
                .await,
        );
        assert!(msg.contains("only Admin"), "{msg}");
        h.stop().await;
    }

    #[tokio::test]
    async fn an_admin_resets_any_password_without_the_old_one() {
        let h = Harness::start(DbConfig::default()).await;
        let mut c = h.connect().await;
        assert!(c.send(login("root", "password")).await.ok);

        // An Admin can already rewrite #users, so no old password is demanded.
        assert!(c.send(passwd(Some("bob"), None, "reset-by-admin")).await.ok);
        let msg = err_text(&c.send(passwd(Some("ghost"), None, "reset-by-admin")).await);
        assert!(msg.contains("no such user"), "{msg}");
        // ...including for itself, so a forgotten admin password is fixable
        // without stopping the server (see also `--reset-password`).
        assert!(c.send(passwd(None, None, "root-new-password")).await.ok);

        let mut bob = h.connect().await;
        assert!(
            err_text(&bob.send(login("bob", "password")).await).contains("invalid credentials")
        );
        let ok = bob.send(login("bob", "reset-by-admin")).await;
        assert!(ok.ok);
        assert_eq!(ok.role.as_deref(), Some("Standard"));
        h.stop().await;
    }

    #[tokio::test]
    async fn a_throttled_account_cannot_brute_force_its_own_password() {
        let h = Harness::start(DbConfig::default()).await;
        let mut c = h.connect().await;
        assert!(c.send(login("bob", "password")).await.ok);
        for _ in 0..4 {
            let msg = err_text(
                &c.send(passwd(None, Some("guess"), "another-password"))
                    .await,
            );
            assert!(msg.contains("invalid credentials"), "{msg}");
        }
        // Guessing is a login attempt: the same backoff applies, checked
        // before argon2 runs — even the right password waits now.
        let msg = err_text(
            &c.send(passwd(None, Some("password"), "another-password"))
                .await,
        );
        assert!(msg.contains("too many failed logins"), "{msg}");
        h.stop().await;
    }
}
