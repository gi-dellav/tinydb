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
    let verified = tokio::task::spawn_blocking(move || {
        users::verify_login(&users_db, &username, &password)
            .map(|role| (username, role))
    })
    .await;
    match verified {
        Ok(Some((username, role))) => {
            session.username = Some(username);
            session.role = Some(role);
            let mut r = Response::ok(id);
            r.role = Some(role.as_str().to_string());
            r
        }
        Ok(None) => Response::err(id, "invalid credentials"),
        Err(e) => Response::err(id, format!("login task failed: {e}")),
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
    match tokio::task::spawn_blocking(move || reads.read(&db_path, &sql, &params)).await {
        Ok(Ok(r)) => {
            let mut resp = Response::ok(id);
            let row_count = r.rows.len();
            resp.columns = Some(r.columns);
            resp.rows = Some(r.rows);
            resp.row_count = Some(row_count);
            resp
        }
        Ok(Err(e)) => Response::err(id, format!("{e:#}")),
        Err(e) => Response::err(id, format!("read task failed: {e}")),
    }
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
    match tokio::task::spawn_blocking(move || admin.list()).await {
        Ok(Ok(names)) => {
            let mut resp = Response::ok(id);
            resp.databases = Some(visible_databases(names, role));
            resp
        }
        Ok(Err(e)) => Response::err(id, format!("{e:#}")),
        Err(e) => Response::err(id, format!("db_list task failed: {e}")),
    }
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
    match tokio::task::spawn_blocking(move || admin.create(&db)).await {
        Ok(Ok(())) => Response::ok(id),
        Ok(Err(e)) => Response::err(id, format!("{e:#}")),
        Err(e) => Response::err(id, format!("db_create task failed: {e}")),
    }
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
    match tokio::task::spawn_blocking(move || admin.drop_db(&db)).await {
        Ok(Ok(())) => Response::ok(id),
        Ok(Err(e)) => Response::err(id, format!("{e:#}")),
        Err(e) => Response::err(id, format!("db_drop task failed: {e}")),
    }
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
    match tokio::task::spawn_blocking(move || admin.backup(&db)).await {
        Ok(Ok(info)) => {
            let mut resp = Response::ok(id);
            resp.backup = Some(Box::new(info));
            resp
        }
        Ok(Err(e)) => Response::err(id, format!("{e:#}")),
        Err(e) => Response::err(id, format!("db_backup task failed: {e}")),
    }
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
    match tokio::task::spawn_blocking(move || admin.backups_of(filter.as_deref())).await {
        Ok(Ok(list)) => {
            let mut resp = Response::ok(id);
            resp.backups = Some(list);
            resp
        }
        Ok(Err(e)) => Response::err(id, format!("{e:#}")),
        Err(e) => Response::err(id, format!("db_backups task failed: {e}")),
    }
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
    match tokio::task::spawn_blocking(move || admin.delete_backup(&db, &backup)).await {
        Ok(Ok(())) => Response::ok(id),
        Ok(Err(e)) => Response::err(id, format!("{e:#}")),
        Err(e) => Response::err(id, format!("db_backup_delete task failed: {e}")),
    }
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
    match tokio::task::spawn_blocking(move || admin.restore(&db, &backup)).await {
        Ok(Ok(undo)) => {
            let mut resp = Response::ok(id);
            resp.backup = undo.map(Box::new);
            resp
        }
        Ok(Err(e)) => Response::err(id, format!("{e:#}")),
        Err(e) => Response::err(id, format!("db_restore task failed: {e}")),
    }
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
    async fn read_line_capped_enforces_limit() {
        let data: &[u8] = b"0123456789012345678901234567890\n";
        let mut r = BufReader::new(data);
        let mut buf = Vec::new();
        assert!(read_line_capped(&mut r, &mut buf, 8).await.is_err());
        // Nothing past the cap is ever buffered, so memory stays bounded.
        assert!(buf.len() <= 8, "buffered {} bytes", buf.len());
    }
}
