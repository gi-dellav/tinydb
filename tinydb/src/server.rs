use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use tinydb_proto_lib::{
    OP_DB_BACKUP, OP_DB_BACKUP_DELETE, OP_DB_BACKUPS, OP_DB_CREATE, OP_DB_DROP, OP_DB_LIST,
    OP_DB_RESTORE, OP_LOGIN, OP_READ, OP_STATS, OP_WRITE, OP_WRITE_BATCH, Request, Response,
    decode_request, encode_response,
};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;

use crate::config::DbConfig;
use crate::db::{ReadPool, WriteRegistry, WriteStmt};
use crate::dbadmin::DbAdmin;
use crate::paths::TinyPaths;
use crate::stats::Stats;
use crate::users::{self, Role, access_for};

#[derive(Clone)]
pub struct ServerState {
    pub paths: Arc<TinyPaths>,
    pub writes: WriteRegistry,
    pub reads: ReadPool,
    pub stats: Arc<Stats>,
    /// Connection limits (`max_conns`, `max_line_bytes`).
    pub config: Arc<DbConfig>,
    /// Admin-only database lifecycle (create/drop/list).
    pub admin: Arc<DbAdmin>,
}

/// Read one `\n`-terminated line, refusing to buffer more than `max` bytes.
///
/// `BufRead::lines()` grows without bound, so a single client sending one
/// enormous line could OOM the process. This caps per-request memory.
async fn read_line_capped<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    max: usize,
) -> anyhow::Result<Option<String>> {
    buf.clear();
    let mut got_newline = false;
    loop {
        let (data, consumed, newline, eof) = {
            let chunk = reader.fill_buf().await?;
            if chunk.is_empty() {
                (Vec::new(), 0, false, true)
            } else {
                match chunk.iter().position(|&b| b == b'\n') {
                    Some(i) => (chunk[..i].to_vec(), i + 1, true, false),
                    None => (chunk.to_vec(), chunk.len(), false, false),
                }
            }
        };
        if buf.len() + data.len() > max {
            anyhow::bail!("request line exceeds {max} bytes");
        }
        buf.extend_from_slice(&data);
        reader.consume(consumed);
        if newline {
            got_newline = true;
            break;
        }
        if eof {
            break;
        }
    }
    // Clean EOF with nothing read: the peer is gone. A bare "\n" still yields
    // an (empty) line so clients may send keepalive newlines.
    if buf.is_empty() && !got_newline {
        return Ok(None);
    }
    let s = String::from_utf8(std::mem::take(buf))
        .map_err(|_| anyhow::anyhow!("request is not valid UTF-8"))?;
    Ok(Some(s.trim_end_matches('\r').to_string()))
}

#[derive(Debug, Default)]
struct Session {
    username: Option<String>,
    role: Option<Role>,
}

pub async fn serve(
    listener: tokio::net::TcpListener,
    acceptor: TlsAcceptor,
    state: ServerState,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) -> anyhow::Result<()> {
    let max_conns = state.config.max_conns;
    let permits = Arc::new(Semaphore::new(max_conns.max(1)));
    let active = Arc::new(AtomicUsize::new(0));

    loop {
        let accepted = tokio::select! {
            r = listener.accept() => r,
            _ = shutdown.changed() => break,
        };
        let (stream, peer) = accepted?;
        // Over the limit: refuse immediately instead of queueing (a queued
        // socket still costs a task + buffers).
        let permit = match permits.clone().try_acquire_owned() {
            Ok(p) => p,
            Err(_) => {
                eprintln!("rejecting {peer}: max_conns={max_conns} reached");
                drop(stream);
                continue;
            }
        };
        let acceptor = acceptor.clone();
        let state = state.clone();
        let conn_shutdown = shutdown.clone();
        let active = active.clone();
        tokio::spawn(async move {
            let _permit = permit;
            active.fetch_add(1, Ordering::Relaxed);
            if let Err(e) = handle_connection(stream, &acceptor, &state, conn_shutdown).await {
                // A peer that vanishes without a TLS close_notify yields
                // `UnexpectedEof`; that is a normal disconnect, not an error.
                if !is_clean_disconnect(&e) {
                    eprintln!("connection {peer} closed with error: {e:#}");
                }
            }
            active.fetch_sub(1, Ordering::Relaxed);
        });
    }

    // Grace period so in-flight requests finish before the writer threads are
    // told to stop (they checkpoint and `PRAGMA optimize` on their way out).
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    while active.load(Ordering::Relaxed) > 0 && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    Ok(())
}

/// True when the error is just the peer dropping the socket without a TLS
/// `close_notify` (`UnexpectedEof`), which rustls reports but is not a fault.
fn is_clean_disconnect(e: &anyhow::Error) -> bool {
    e.chain().any(|cause| {
        cause
            .downcast_ref::<std::io::Error>()
            .is_some_and(|io| io.kind() == std::io::ErrorKind::UnexpectedEof)
    })
}

async fn handle_connection(
    stream: TcpStream,
    acceptor: &TlsAcceptor,
    state: &ServerState,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) -> anyhow::Result<()> {
    // The handshake must be cancellable too: a peer that opens a socket and
    // sends nothing would otherwise hold a permit past shutdown.
    let tls: TlsStream<TcpStream> = tokio::select! {
        t = acceptor.accept(stream) => t?,
        _ = shutdown.changed() => return Ok(()),
    };
    let (reader, mut writer) = tokio::io::split(tls);
    let mut reader = BufReader::new(reader);
    let mut buf = Vec::new();
    let max_line = state.config.max_line_bytes;
    let mut session = Session::default();

    loop {
        let line = tokio::select! {
            r = read_line_capped(&mut reader, &mut buf, max_line) => r?,
            _ = shutdown.changed() => return Ok(()),
        };
        let Some(line) = line else { return Ok(()) };
        if line.trim().is_empty() {
            continue;
        }
        let resp = match decode_request(&line) {
            Ok(req) => dispatch(req, &mut session, state).await,
            Err(e) => Response::err(0, format!("invalid request: {e}")),
        };
        writer.write_all(encode_response(&resp)?.as_bytes()).await?;
    }
}

async fn dispatch(req: Request, session: &mut Session, state: &ServerState) -> Response {
    match req.op.as_str() {
        OP_LOGIN => op_login(req, session, state).await,
        OP_READ => op_read(req, session, state).await,
        OP_WRITE => op_write(req, session, state).await,
        OP_WRITE_BATCH => op_write_batch(req, session, state).await,
        OP_STATS => op_stats(req, session, state).await,
        OP_DB_LIST => op_db_list(req, session, state).await,
        OP_DB_CREATE => op_db_create(req, session, state).await,
        OP_DB_DROP => op_db_drop(req, session, state).await,
        #[cfg(feature = "backup")]
        OP_DB_BACKUP => op_db_backup(req, session, state).await,
        #[cfg(feature = "backup")]
        OP_DB_BACKUPS => op_db_backups(req, session, state).await,
        #[cfg(feature = "backup")]
        OP_DB_BACKUP_DELETE => op_db_backup_delete(req, session, state).await,
        #[cfg(feature = "backup")]
        OP_DB_RESTORE => op_db_restore(req, session, state).await,
        #[cfg(not(feature = "backup"))]
        OP_DB_BACKUP | OP_DB_BACKUPS | OP_DB_BACKUP_DELETE | OP_DB_RESTORE => Response::err(
            req.id,
            "backups are not supported by this build (no `backup` feature)",
        ),
        other => Response::err(
            req.id,
            format!(
                "unknown op '{other}' (want login|read|write|write_batch|stats|\
                  db_list|db_create|db_drop|db_backup|db_backups|db_backup_delete|db_restore)"
            ),
        ),
    }
}

async fn op_login(req: Request, session: &mut Session, state: &ServerState) -> Response {
    let (Some(username), Some(password)) = (req.username, req.password) else {
        return Response::err(req.id, "login requires username and password");
    };
    // Argon2 verify is expensive (~50-200ms): keep it off the async executor.
    let users_db = state.paths.users_db.clone();
    let id = req.id;
    let res = run_blocking("login", id, move || {
        users::verify_login(&users_db, &username, &password)
            .map(|role| (username, role))
            .ok_or_else(|| anyhow::anyhow!("invalid credentials"))
    })
    .await;
    resolve(id, res, |(username, role)| {
        session.username = Some(username);
        session.role = Some(role);
        let mut r = Response::ok(id);
        r.role = Some(role.as_str().to_string());
        r
    })
}

/// Run blocking (SQLite, argon2, filesystem) work off the async executor. A
/// worker that panics becomes an error response instead of killing the
/// connection handler with a `JoinError`.
async fn run_blocking<T: Send + 'static>(
    what: &str,
    id: u64,
    f: impl FnOnce() -> T + Send + 'static,
) -> Result<T, Response> {
    match tokio::task::spawn_blocking(f).await {
        Ok(v) => Ok(v),
        Err(e) => Err(Response::err(id, format!("{what} task failed: {e}"))),
    }
}

/// Turn a blocking op's outcome into a response: a panicked worker and a
/// failed op both answer with an error, so every op shares one tested path.
fn resolve<T>(
    id: u64,
    res: Result<anyhow::Result<T>, Response>,
    on_ok: impl FnOnce(T) -> Response,
) -> Response {
    match res {
        Ok(Ok(v)) => on_ok(v),
        Ok(Err(e)) => Response::err(id, format!("{e:#}")),
        Err(resp) => resp,
    }
}

fn require_auth(req: &Request, session: &Session) -> Result<Role, Response> {
    match session.role {
        Some(role) => Ok(role),
        None => Err(Response::err(req.id, "not authenticated: call login first")),
    }
}

/// Database lifecycle is Admin-only, independent of per-DB name policy.
fn require_admin(req: &Request, session: &Session) -> Result<Role, Response> {
    let role = require_auth(req, session)?;
    if !role.is_admin() {
        return Err(Response::err(
            req.id,
            "forbidden: database management is Admin-only",
        ));
    }
    Ok(role)
}

fn check_access(
    req: &Request,
    role: Role,
    is_read: bool,
) -> Result<String, Response> {
    let db = req.db.clone().unwrap_or_default();
    if db.is_empty() {
        return Err(Response::err(req.id, "missing db"));
    }
    let access = access_for(&db, role);
    match access {
        crate::users::Access::Allow => Ok(db),
        crate::users::Access::ReadOnly if is_read => Ok(db),
        crate::users::Access::ReadOnly => Err(Response::err(
            req.id,
            format!("forbidden: ~dbs are readonly for Standard"),
        )),
        crate::users::Access::Deny => Err(Response::err(
            req.id,
            format!("forbidden: {db} is admin-only"),
        )),
    }
}

async fn op_read(req: Request, session: &Session, state: &ServerState) -> Response {
    let role = match require_auth(&req, session) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let db = match check_access(&req, role, true) {
        Ok(db) => db,
        Err(resp) => return resp,
    };
    let Some(sql) = req.sql else {
        return Response::err(req.id, "read requires sql");
    };
    let params = req.params.unwrap_or_default();
    let db_path = match state.paths.db_path(&db) {
        Ok(_) => db.clone(),
        Err(e) => return Response::err(req.id, format!("{e:#}")),
    };
    // Blocking sqlite read on a blocking thread; reads never touch the write queue.
    let id = req.id;
    let reads = state.reads.clone();
    let res = run_blocking("read", id, move || reads.read(&db_path, &sql, &params)).await;
    resolve(id, res, |r| {
        let mut resp = Response::ok(id);
        let row_count = r.rows.len();
        resp.columns = Some(r.columns);
        resp.rows = Some(r.rows);
        resp.row_count = Some(row_count);
        resp
    })
}

async fn op_write(req: Request, session: &Session, state: &ServerState) -> Response {
    let role = match require_auth(&req, session) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let db = match check_access(&req, role, false) {
        Ok(db) => db,
        Err(resp) => return resp,
    };
    let Some(sql) = req.sql else {
        return Response::err(req.id, "write requires sql");
    };
    let params = req.params.unwrap_or_default();
    match state.writes.submit(&db, sql, params).await {
        Ok(w) => {
            let mut resp = Response::ok(req.id);
            resp.rows_affected = Some(w.rows_affected);
            resp.last_insert_rowid = Some(w.last_insert_rowid);
            resp
        }
        Err(e) => Response::err(req.id, format!("{e:#}")),
    }
}

async fn op_write_batch(req: Request, session: &Session, state: &ServerState) -> Response {
    let role = match require_auth(&req, session) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let db = match check_access(&req, role, false) {
        Ok(db) => db,
        Err(resp) => return resp,
    };
    let Some(sqls) = req.sqls else {
        return Response::err(req.id, "write_batch requires sqls: array of SQL strings");
    };
    // `params`, when present, bind to every statement in the batch.
    let params = req.params.unwrap_or_default();
    let stmts: Vec<WriteStmt> = sqls
        .into_iter()
        .map(|s| WriteStmt::new(s, params.clone()))
        .collect();
    match state.writes.submit_batch(&db, stmts).await {
        Ok(b) => {
            let mut resp = Response::ok(req.id);
            resp.rows_affected = Some(b.rows_affected);
            resp.last_insert_rowid = Some(b.last_insert_rowid);
            resp.statements = Some(b.statements);
            resp
        }
        Err(e) => Response::err(req.id, format!("{e:#}")),
    }
}

async fn op_stats(req: Request, session: &Session, state: &ServerState) -> Response {
    if require_auth(&req, session).is_err() {
        return Response::err(req.id, "not authenticated: call login first");
    }
    let mut resp = Response::ok(req.id);
    resp.stats = Some(state.stats.snapshot());
    resp
}

/// Database names `role` is allowed to see at all.
///
/// Any authenticated user may list databases, but a `#...` name is invisible
/// to Standard accounts: the list must never advertise a database the caller
/// would be denied on open.
fn visible_databases(names: Vec<String>, role: Role) -> Vec<String> {
    names
        .into_iter()
        .filter(|name| access_for(name, role) != crate::users::Access::Deny)
        .collect()
}

async fn op_db_list(req: Request, session: &Session, state: &ServerState) -> Response {
    let role = match require_auth(&req, session) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let admin = state.admin.clone();
    let id = req.id;
    let res = run_blocking("db_list", id, move || admin.list()).await;
    resolve(id, res, |names| {
        let mut resp = Response::ok(id);
        resp.databases = Some(visible_databases(names, role));
        resp
    })
}

async fn op_db_create(req: Request, session: &Session, state: &ServerState) -> Response {
    if let Err(resp) = require_admin(&req, session) {
        return resp;
    }
    let Some(db) = req.db else {
        return Response::err(req.id, "db_create requires db");
    };
    let admin = state.admin.clone();
    let id = req.id;
    // A create touches the filesystem and opens a connection: blocking work.
    let res = run_blocking("db_create", id, move || admin.create(&db)).await;
    resolve(id, res, |()| Response::ok(id))
}

async fn op_db_drop(req: Request, session: &Session, state: &ServerState) -> Response {
    if let Err(resp) = require_admin(&req, session) {
        return resp;
    }
    let Some(db) = req.db else {
        return Response::err(req.id, "db_drop requires db");
    };
    let admin = state.admin.clone();
    let id = req.id;
    // Joins the DB's writer thread: must not run on the async executor.
    let res = run_blocking("db_drop", id, move || admin.drop_db(&db)).await;
    resolve(id, res, |()| Response::ok(id))
}

/// Backup ops are Admin-only, like `db_create`/`db_drop` — and each one is a
/// long filesystem job (the snapshot copies pages), so it runs off the
/// executor. Without the `backup` feature the ops are rejected in `dispatch`.
#[cfg(feature = "backup")]
async fn op_db_backup(req: Request, session: &Session, state: &ServerState) -> Response {
    if let Err(resp) = require_admin(&req, session) {
        return resp;
    }
    let Some(db) = req.db else {
        return Response::err(req.id, "db_backup requires db");
    };
    let admin = state.admin.clone();
    let id = req.id;
    let res = run_blocking("db_backup", id, move || admin.backup(&db)).await;
    resolve(id, res, |info| {
        let mut resp = Response::ok(id);
        resp.backup = Some(Box::new(info));
        resp
    })
}

#[cfg(feature = "backup")]
async fn op_db_backups(req: Request, session: &Session, state: &ServerState) -> Response {
    if let Err(resp) = require_admin(&req, session) {
        return resp;
    }
    let admin = state.admin.clone();
    let id = req.id;
    // No `db` lists every database's snapshots.
    let filter = req.db;
    let res = run_blocking("db_backups", id, move || admin.backups_of(filter.as_deref())).await;
    resolve(id, res, |list| {
        let mut resp = Response::ok(id);
        resp.backups = Some(list);
        resp
    })
}

#[cfg(feature = "backup")]
async fn op_db_backup_delete(req: Request, session: &Session, state: &ServerState) -> Response {
    if let Err(resp) = require_admin(&req, session) {
        return resp;
    }
    let Some(db) = req.db else {
        return Response::err(req.id, "db_backup_delete requires db");
    };
    let Some(backup) = req.backup else {
        return Response::err(req.id, "db_backup_delete requires backup id");
    };
    let admin = state.admin.clone();
    let id = req.id;
    let res = run_blocking("db_backup_delete", id, move || admin.delete_backup(&db, &backup)).await;
    resolve(id, res, |()| Response::ok(id))
}

#[cfg(feature = "backup")]
async fn op_db_restore(req: Request, session: &Session, state: &ServerState) -> Response {
    if let Err(resp) = require_admin(&req, session) {
        return resp;
    }
    let Some(db) = req.db else {
        return Response::err(req.id, "db_restore requires db");
    };
    // Never "latest": restoring the wrong snapshot destroys data.
    let Some(backup) = req.backup else {
        return Response::err(req.id, "db_restore requires backup id");
    };
    let admin = state.admin.clone();
    let id = req.id;
    // Joins the DB's writer thread: must not run on the async executor.
    let res = run_blocking("db_restore", id, move || admin.restore(&db, &backup)).await;
    resolve(id, res, |undo| {
        let mut resp = Response::ok(id);
        resp.backup = undo.map(Box::new);
        resp
    })
}

#[cfg(test)]
mod tests {
    use super::*;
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
            read_line_capped(&mut r, &mut buf, 16).await.unwrap().as_deref(),
            Some("abc")
        );
        assert_eq!(
            read_line_capped(&mut r, &mut buf, 16).await.unwrap().as_deref(),
            Some("def")
        );
        // A bare newline is a (empty) line, not EOF: keepalives stay legal.
        assert_eq!(
            read_line_capped(&mut r, &mut buf, 16).await.unwrap().as_deref(),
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
            read_line_capped(&mut r, &mut buf, 64).await.unwrap().as_deref(),
            Some("hello world")
        );
        assert_eq!(
            read_line_capped(&mut r, &mut buf, 64).await.unwrap().as_deref(),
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
    // End to end over TLS: a real listener, a real handshake, real SQLite.
    // -----------------------------------------------------------------------

    use std::net::SocketAddr;
    use std::path::PathBuf;
    use crate::backup::BackupStore;
    use crate::config::BackupConfig;
    use tinydb_proto_lib::encode_request;
    use tokio::io::{AsyncWriteExt, ReadHalf, WriteHalf};
    use tokio::net::TcpStream;
    use tokio_rustls::client::TlsStream as ClientTls;
    use tokio_rustls::TlsConnector;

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
            users::create_user_direct(&paths.users_db, &config, "root", "pw", Role::Admin)
                .unwrap();
            users::create_user_direct(&paths.users_db, &config, "bob", "pw", Role::Standard)
                .unwrap();
            let acceptor = crate::tls::acceptor(
                crate::tls::load_or_generate(&paths, false).unwrap(),
            );
            let cert_pem = std::fs::read(&paths.cert_file).unwrap();
            let paths = Arc::new(paths);
            let stats = Arc::new(Stats::default());
            let writes = WriteRegistry::new(paths.clone(), config.clone(), stats.clone());
            let reads = ReadPool::new(paths.clone(), config.clone(), stats.clone());
            let admin = DbAdmin::new(
                paths.clone(),
                config.clone(),
                writes.clone(),
                reads.clone(),
            )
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
        assert!(err_text(&c.send(login("ghost", "pw")).await).contains("invalid credentials"));
        let ok = c.send(login("root", "pw")).await;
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
        assert!(err_text(&c.send(write_req("shop", "INSERT INTO nope(v) VALUES(1)")).await).contains("no such table"));
        let mut broken_batch = db_req(OP_WRITE_BATCH, "shop");
        broken_batch.sqls = Some(vec!["INSERT INTO nope(v) VALUES(1)".to_string()]);
        assert!(!c.send(broken_batch).await.ok);

        assert!(err_text(&c.send(db_req(OP_READ, "shop")).await).contains("requires sql"));
        assert!(err_text(&c.send(db_req(OP_READ, "")).await).contains("missing db"));
        assert!(err_text(&c.send(read_req("shop", "SELECT * FROM nope")).await).contains("prepare"));
        let rows = c.send(read_req("shop", "SELECT id, v FROM t ORDER BY id")).await;
        assert!(rows.ok);
        assert_eq!(rows.row_count, Some(2));
        assert_eq!(rows.columns.unwrap(), vec!["id".to_string(), "v".to_string()]);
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
        assert!(restored.backup.is_some(), "the pre-restore snapshot is returned");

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
        assert!(admin.send(login("root", "pw")).await.ok);
        assert!(admin.send(db_req(OP_DB_CREATE, "~shared")).await.ok);
        assert!(admin.send(db_req(OP_DB_CREATE, "shop")).await.ok);
        assert!(
            admin
                .send(write_req("~shared", "CREATE TABLE t(id INTEGER PRIMARY KEY)"))
                .await
                .ok
        );

        let mut bob = h.connect().await;
        let logged = bob.send(login("bob", "pw")).await;
        assert_eq!(logged.role.as_deref(), Some("Standard"));
        // Only the databases bob may open are advertised.
        assert_eq!(
            bob.send(req(OP_DB_LIST)).await.databases.unwrap(),
            vec!["shop".to_string(), "~shared".to_string()]
        );
        // Read-only databases accept reads and refuse writes.
        assert!(bob.send(read_req("~shared", "SELECT * FROM t")).await.ok);
        assert!(
            err_text(&bob.send(write_req("~shared", "INSERT INTO t DEFAULT VALUES")).await)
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
        assert!(
            err_text(&bob.send(db_req(OP_DB_CREATE, "x")).await).contains("Admin-only")
        );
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
        assert!(c.send(login("root", "pw")).await.ok);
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
        assert!(fresh.send(login("root", "pw")).await.ok);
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
        assert!(first.send(login("root", "pw")).await.ok);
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

    #[tokio::test]
    async fn shutdown_drains_an_idle_connection_and_a_bare_handshake() {
        let h = Harness::start(DbConfig::default()).await;
        let mut c = h.connect().await;
        assert!(c.send(login("root", "pw")).await.ok);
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
}
