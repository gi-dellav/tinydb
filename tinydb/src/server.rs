// `Response` is the error type of the auth/access guards by design: every op
// handler returns one, and boxing it would ripple through the whole request
// path for no measurable gain.
#![allow(clippy::result_large_err)]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use tinydb_proto_lib::{
    OP_DB_BACKUP, OP_DB_BACKUP_DELETE, OP_DB_BACKUPS, OP_DB_CREATE, OP_DB_DROP, OP_DB_LIST,
    OP_DB_RESTORE, OP_LOGIN, OP_PASSWD, OP_READ, OP_STATS, OP_WRITE, OP_WRITE_BATCH, Request,
    Response, decode_request, encode_response,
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
use crate::throttle::LoginThrottle;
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
    /// Failed-login backoff, shared by every connection.
    pub login_throttle: Arc<LoginThrottle>,
}

/// Read one `\n`-terminated line, refusing to buffer more than `max` bytes.
///
/// `BufRead::lines()` grows without bound, so a single client sending one
/// enormous line could OOM the process. This caps per-request memory.
pub async fn read_line_capped<R: AsyncBufRead + Unpin>(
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
pub struct Session {
    pub username: Option<String>,
    pub role: Option<Role>,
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
pub fn is_clean_disconnect(e: &anyhow::Error) -> bool {
    e.chain().any(|cause| {
        cause
            .downcast_ref::<std::io::Error>()
            .is_some_and(|io| io.kind() == std::io::ErrorKind::UnexpectedEof)
    })
}

/// Drive the TLS handshake, giving up after `timeout_ms` (0 = no limit).
async fn accept_within(
    acceptor: &TlsAcceptor,
    stream: TcpStream,
    timeout_ms: u64,
) -> anyhow::Result<TlsStream<TcpStream>> {
    if timeout_ms == 0 {
        return Ok(acceptor.accept(stream).await?);
    }
    match tokio::time::timeout(
        std::time::Duration::from_millis(timeout_ms),
        acceptor.accept(stream),
    )
    .await
    {
        Ok(t) => Ok(t?),
        Err(_) => anyhow::bail!("TLS handshake did not finish within {timeout_ms}ms"),
    }
}

async fn handle_connection(
    stream: TcpStream,
    acceptor: &TlsAcceptor,
    state: &ServerState,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) -> anyhow::Result<()> {
    // The handshake must be cancellable and bounded: a peer that opens a
    // socket and sends nothing would otherwise hold a permit past shutdown, or
    // for as long as it likes once the listener is waiting again.
    let handshake_ms = state.config.handshake_timeout_ms;
    let tls: TlsStream<TcpStream> = tokio::select! {
        t = accept_within(acceptor, stream, handshake_ms) => t?,
        _ = shutdown.changed() => return Ok(()),
    };
    let (reader, mut writer) = tokio::io::split(tls);
    let mut reader = BufReader::new(reader);
    let mut buf = Vec::new();
    let max_line = state.config.max_line_bytes;
    let mut session = Session::default();
    // Absolute deadline for the first login: a socket that never authenticates
    // must not keep its permit forever either. Authenticated sessions are not
    // timed out, so a logged-in client may idle.
    let auth_ms = state.config.auth_timeout_ms;
    let auth_deadline = (auth_ms > 0)
        .then(|| tokio::time::Instant::now() + std::time::Duration::from_millis(auth_ms));

    loop {
        let line = match auth_deadline {
            Some(deadline) if session.role.is_none() => {
                tokio::select! {
                    r = tokio::time::timeout_at(
                        deadline,
                        read_line_capped(&mut reader, &mut buf, max_line),
                    ) => match r {
                        Ok(r) => r?,
                        Err(_) => anyhow::bail!("no login within {auth_ms}ms"),
                    },
                    _ = shutdown.changed() => return Ok(()),
                }
            }
            _ => {
                tokio::select! {
                    r = read_line_capped(&mut reader, &mut buf, max_line) => r?,
                    _ = shutdown.changed() => return Ok(()),
                }
            }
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
        OP_PASSWD => op_passwd(req, session, state).await,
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
            format!("unknown op '{other}' (want {})", known_ops()),
        ),
    }
}

/// Ops this build serves, for the "unknown op" message: a build without the
/// `backup` feature must not advertise ops it cannot run.
fn known_ops() -> &'static str {
    #[cfg(feature = "backup")]
    {
        "login|passwd|read|write|write_batch|stats|db_list|db_create|db_drop|\
         db_backup|db_backups|db_backup_delete|db_restore"
    }
    #[cfg(not(feature = "backup"))]
    {
        "login|passwd|read|write|write_batch|stats|db_list|db_create|db_drop"
    }
}

async fn op_login(req: Request, session: &mut Session, state: &ServerState) -> Response {
    let (Some(username), Some(password)) = (req.username, req.password) else {
        return Response::err(req.id, "login requires username and password");
    };
    // Throttle before the hash: a locked account must not cost an argon2 run.
    if let Some(wait) = state.login_throttle.check(&username) {
        return Response::err(
            req.id,
            format!(
                "too many failed logins: retry in {}s",
                wait.as_secs().max(1)
            ),
        );
    }
    // Argon2 verify is expensive (~50-200ms): keep it off the async executor.
    let users_db = state.paths.users_db.clone();
    let id = req.id;
    let name = username.clone();
    let res = run_blocking("login", id, move || {
        users::verify_login(&users_db, &username, &password)
            .map(|role| (username, role))
            .ok_or_else(|| anyhow::anyhow!("invalid credentials"))
    })
    .await;
    match &res {
        // A crashed worker is not a wrong password: only a refused credential counts.
        Ok(Err(_)) => state.login_throttle.failure(&name),
        _ => state.login_throttle.success(&name),
    }
    resolve(id, res, |(username, role)| {
        session.username = Some(username);
        session.role = Some(role);
        let mut r = Response::ok(id);
        r.role = Some(role.as_str().to_string());
        r
    })
}

/// Shortest password the server stores, so a reset cannot leave a one-character
/// secret behind. Defined by the protocol crate so `passwd`, `users add`,
/// `--bootstrap-admin`, `--reset-password` and the CLI all enforce one rule.
pub const MIN_PASSWORD_LEN: usize = tinydb_proto_lib::MIN_PASSWORD_LEN;

/// Change a password: the one op that lets a Standard account write to the
/// Admin-only `#users` database.
///
/// Two shapes, one op:
/// - a Standard account changes **its own** and proves the current one
///   (`password`), because `write` on `#users` is refused for it;
/// - an Admin may set **anyone's** (including its own) without the old one: it
///   can already rewrite `#users` directly, so demanding proof here would only
///   add a way to lock itself out.
///
/// Deliberately bypasses `check_access`: that Admin-only gate on `#users` is
/// exactly what blocks self-service.
async fn op_passwd(req: Request, session: &Session, state: &ServerState) -> Response {
    let (caller, role) = match (&session.username, session.role) {
        (Some(username), Some(role)) => (username.clone(), role),
        _ => return Response::err(req.id, "not authenticated: call login first"),
    };
    let Some(new_password) = req.new_password else {
        return Response::err(req.id, "passwd requires new_password");
    };
    if let Err(e) = users::check_password(&new_password) {
        return Response::err(req.id, format!("{e:#}"));
    }
    let target = req.username.clone().unwrap_or_else(|| caller.clone());
    let must_prove = !role.is_admin();
    if must_prove && target != caller {
        return Response::err(
            req.id,
            "forbidden: only Admin can change another user's password",
        );
    }
    if must_prove && req.password.is_none() {
        return Response::err(req.id, "passwd requires password (the current one)");
    }
    // Re-typing the current password is a login attempt: same throttle, checked
    // before the hash so a locked-out name costs nothing.
    if must_prove && let Some(wait) = state.login_throttle.check(&caller) {
        return Response::err(
            req.id,
            format!(
                "too many failed logins: retry in {}s",
                wait.as_secs().max(1)
            ),
        );
    }

    let id = req.id;
    let (users_db, current) = (state.paths.users_db.clone(), req.password.clone());
    let user = caller.clone();
    // Verify the old password and hash the new one in ONE blocking hop: argon2
    // costs 50-200ms each, and the executor must not carry that.
    let prepared = run_blocking("passwd", id, move || -> anyhow::Result<Option<String>> {
        if must_prove
            && users::verify_login(&users_db, &user, &current.unwrap_or_default()).is_none()
        {
            return Ok(None);
        }
        Ok(Some(users::hash_password(&new_password)?))
    })
    .await;
    let hash = match prepared {
        Ok(Ok(Some(hash))) => {
            state.login_throttle.success(&caller);
            hash
        }
        Ok(Ok(None)) => {
            state.login_throttle.failure(&caller);
            return Response::err(id, "invalid credentials");
        }
        Ok(Err(e)) => return Response::err(id, format!("{e:#}")),
        Err(resp) => return resp,
    };

    // The hash is computed above, so this write carries no plaintext and needs
    // no SQL helper: `#users` only ever sees a PHC string.
    match state
        .writes
        .submit(
            "#users",
            "UPDATE users SET password_hash = ?1 WHERE username = ?2".to_string(),
            vec![serde_json::json!(hash), serde_json::json!(target)],
        )
        .await
    {
        Ok(w) if w.rows_affected == 1 => Response::ok(id),
        Ok(_) => Response::err(id, format!("no such user '{target}'")),
        Err(e) => Response::err(id, format!("{e:#}")),
    }
}

/// Run blocking (SQLite, argon2, filesystem) work off the async executor. A
/// worker that panics becomes an error response instead of killing the
/// connection handler with a `JoinError`.
pub async fn run_blocking<T: Send + 'static>(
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
pub fn resolve<T>(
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
pub fn require_admin(req: &Request, session: &Session) -> Result<Role, Response> {
    let role = require_auth(req, session)?;
    if !role.is_admin() {
        return Err(Response::err(
            req.id,
            "forbidden: database management is Admin-only",
        ));
    }
    Ok(role)
}

/// Writes go to a database that already exists, unless the caller is Admin.
///
/// Creating a database is the Admin-only `db_create` op: without this guard a
/// Standard account could mint one implicitly by writing to a fresh name, which
/// also spawns a writer thread and a file per name. The read path already
/// refuses a missing database, so this keeps the two symmetrical. `#users`
/// always exists, and an Admin keeps the shortcut (it owns the file layout).
fn check_db_exists(
    req: &Request,
    role: Role,
    state: &ServerState,
    db: &str,
) -> Result<(), Response> {
    if role.is_admin() {
        return Ok(());
    }
    match state.paths.db_path(db) {
        Ok(path) if path.is_file() => Ok(()),
        Ok(_) => Err(Response::err(
            req.id,
            format!("database '{db}' does not exist (an Admin creates databases)"),
        )),
        Err(e) => Err(Response::err(req.id, format!("{e:#}"))),
    }
}

fn check_access(req: &Request, role: Role, is_read: bool) -> Result<String, Response> {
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
            "forbidden: ~dbs are readonly for Standard",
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
    if let Err(resp) = check_db_exists(&req, role, state, &db) {
        return resp;
    }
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
    if let Err(resp) = check_db_exists(&req, role, state, &db) {
        return resp;
    }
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
pub fn visible_databases(names: Vec<String>, role: Role) -> Vec<String> {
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
    let res = run_blocking("db_backups", id, move || {
        admin.backups_of(filter.as_deref())
    })
    .await;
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
    let res = run_blocking("db_backup_delete", id, move || {
        admin.delete_backup(&db, &backup)
    })
    .await;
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
