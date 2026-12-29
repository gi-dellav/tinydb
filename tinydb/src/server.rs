// `Response` is the error type of the auth/access guards by design: every op
// handler returns one, and boxing it would ripple through the whole request
// path for no measurable gain.
#![allow(clippy::result_large_err)]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use tinydb_proto_lib::scram::{KdfParams, Purpose, Verifier};
use tinydb_proto_lib::{
    AuthChallenge, OP_DB_BACKUP, OP_DB_BACKUP_DELETE, OP_DB_BACKUPS, OP_DB_CREATE, OP_DB_DROP,
    OP_DB_LIST, OP_DB_RESTORE, OP_LOGIN, OP_PASSWD, OP_READ, OP_STATS, OP_USER_ADD, OP_WRITE,
    OP_WRITE_BATCH, Request, Response, decode_request, encode_response, scram,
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
    /// Per-install secret (`<root>/auth.key`) behind the fake salts that make
    /// the login challenge useless for enumerating accounts.
    pub auth_secret: Arc<[u8; 32]>,
    /// `users.db` read-only, kept open: the session refresh reads one row per
    /// authenticated request.
    pub users_roles: Arc<users::RoleReader>,
    /// Account epochs: what ends a session that is already open.
    pub sessions: Arc<SessionEpochs>,
}

/// One counter per account, bumped when its credentials change.
///
/// A connection owns its session and nothing else keeps a list of them, so a
/// password change would otherwise leave every session already logged in as
/// that account alive for as long as the socket lives — which, for a client
/// that never disconnects, is forever. Each session records the epoch it
/// logged in under; a request whose epoch no longer matches is answered as a
/// fresh connection would be, and the session is dropped.
#[derive(Default)]
pub struct SessionEpochs {
    inner: std::sync::Mutex<std::collections::HashMap<String, u64>>,
    /// Bumped by [`SessionEpochs::revoke_all`]: an edit of the account table
    /// that the server did not make itself (a raw `write` on `#users`) says
    /// nothing about *which* accounts changed, so it costs every session its
    /// cached role and nothing finer is safe.
    world: std::sync::atomic::AtomicU64,
}

impl SessionEpochs {
    /// The account's current epoch: 0 until something revokes it.
    pub fn epoch(&self, username: &str) -> u64 {
        self.lock().get(username).copied().unwrap_or(0)
    }

    /// End every session for `username` and return the new epoch, so the
    /// connection that caused the change (a password change on itself) can
    /// stay logged in.
    pub fn revoke(&self, username: &str) -> u64 {
        let mut map = self.lock();
        let next = map.get(username).copied().unwrap_or(0).saturating_add(1);
        map.insert(username.to_string(), next);
        next
    }

    /// End every session in the process; returns the new world epoch for the
    /// caller to adopt if it wants to stay logged in.
    pub fn revoke_all(&self) -> u64 {
        self.world.fetch_add(1, Ordering::Relaxed) + 1
    }

    /// The current world epoch.
    pub fn world(&self) -> u64 {
        self.world.load(Ordering::Relaxed)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, std::collections::HashMap<String, u64>> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }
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

/// Half-finished login or password change: step 1 built it, step 2 has to
/// answer it. Taken (never reused) by step 2, so a proof cannot be replayed and
/// a failed attempt must fetch a fresh challenge.
#[derive(Debug)]
struct Pending {
    username: String,
    /// `None` when the account does not exist: step 2 then does the same
    /// arithmetic and refuses, instead of refusing early and leaking the name.
    verifier: Option<Verifier>,
    role: Option<Role>,
    client_nonce: Vec<u8>,
    server_nonce: Vec<u8>,
}

/// Failed credential checks one connection may make. The throttle is keyed by
/// username, so it stops a guessing run against *one* account but not a spray
/// across thousands of names — each of which gets three free guesses. Counting
/// per connection closes that, and a client that fails this often is better off
/// reconnecting anyway.
pub const MAX_CONN_FAILURES: u32 = 10;

/// `Some(error)` once this connection has spent its failure budget.
fn conn_budget_spent(session: &Session) -> Option<String> {
    (session.failures >= MAX_CONN_FAILURES).then(|| {
        format!(
            "too many failed logins on this connection ({MAX_CONN_FAILURES}); reconnect to try again"
        )
    })
}

#[derive(Debug, Default)]
pub struct Session {
    pub username: Option<String>,
    pub role: Option<Role>,
    /// The account's epoch when this session logged in (see [`SessionEpochs`]).
    epoch: u64,
    /// The world epoch (an out-of-band edit of the account table) it belongs to.
    world: u64,
    /// Failed credential checks on this connection, so one socket cannot spray
    /// guesses at many accounts (the throttle is per name, which stops a run
    /// against one account and nothing else).
    failures: u32,
    pending: Option<Pending>,
    /// RFC 9266 style channel binding: the TLS session's exporter, mixed into
    /// every proof transcript on this connection. Empty only in tests, which
    /// build a `Session` without a connection behind it.
    channel_binding: Vec<u8>,
}

/// The connection's channel binding: keying material exported from the TLS
/// session both sides already share. A relay sitting between two TLS
/// connections sees two different values, so neither half of the exchange can
/// be forwarded: the client's proof no longer verifies.
fn channel_binding<D>(conn: &rustls::ConnectionCommon<D>) -> Vec<u8> {
    conn.export_keying_material([0u8; scram::BINDING_LEN], scram::EXPORTER_LABEL, None)
        .expect("the handshake is done, so a 32-byte exporter cannot fail")
        .to_vec()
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
    let binding = channel_binding(tls.get_ref().1);
    let (reader, mut writer) = tokio::io::split(tls);
    let mut reader = BufReader::new(reader);
    let mut buf = Vec::new();
    let max_line = state.config.max_line_bytes;
    let mut session = Session {
        channel_binding: binding,
        ..Session::default()
    };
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

/// Bring the session in line with the account it belongs to.
///
/// A session holds a copy of the role its account row had at login, plus the
/// epochs that say whether the *server* changed that row since. Both can be
/// stale: another process (`tinydb-cli users ...` against the same root) can
/// demote, delete or re-key the account while this connection sits logged in
/// as it, and an Admin that keeps acting on the role it logged in with is an
/// Admin that no longer exists. So the row is read again here — one indexed
/// lookup on a tiny database, per authenticated request — and the session is
/// dropped when the account is gone or its epoch moved.
async fn refresh_session(
    req: &Request,
    session: &mut Session,
    state: &ServerState,
) -> Option<Response> {
    let username = session.username.clone()?;
    if session.epoch != state.sessions.epoch(&username) || session.world != state.sessions.world() {
        return Some(end_session(
            req.id,
            session,
            "session ended (the account changed): log in again",
        ));
    }
    let roles = state.users_roles.clone();
    let who = username.clone();
    let id = req.id;
    match run_blocking("session", id, move || roles.role_of(&who)).await {
        Ok(Some(role)) => {
            session.role = Some(role);
            None
        }
        Ok(None) => Some(end_session(
            id,
            session,
            "session ended (the account is gone): log in again",
        )),
        Err(resp) => Some(resp),
    }
}

/// Drop everything this connection was allowed to do.
fn end_session(id: u64, session: &mut Session, why: &str) -> Response {
    session.username = None;
    session.role = None;
    Response::err(id, why)
}

async fn dispatch(req: Request, session: &mut Session, state: &ServerState) -> Response {
    if let Some(resp) = refresh_session(&req, session, state).await {
        return resp;
    }
    match req.op.as_str() {
        OP_LOGIN => op_login(req, session, state).await,
        OP_PASSWD => op_passwd(req, session, state).await,
        OP_USER_ADD => op_user_add(req, session, state).await,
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
        "login|passwd|user_add|read|write|write_batch|stats|db_list|db_create|db_drop|\
         db_backup|db_backups|db_backup_delete|db_restore"
    }
    #[cfg(not(feature = "backup"))]
    {
        "login|passwd|user_add|read|write|write_batch|stats|db_list|db_create|db_drop"
    }
}

/// Answer step 1: the salt, the cost and a fresh nonce the client must bind
/// its proof to. Called with the name the *caller* may prove, never the target
/// of a password change.
async fn start_exchange(
    id: u64,
    user: &str,
    client_nonce: Option<&str>,
    session: &mut Session,
    state: &ServerState,
) -> Result<AuthChallenge, Response> {
    // Exactly a nonce's length, checked before the field is decoded.
    let Some(client_nonce) = client_nonce.and_then(|n| scram::unb64_len(n, scram::NONCE_LEN))
    else {
        return Err(Response::err(
            id,
            format!("client_nonce must be {} bytes", scram::NONCE_LEN),
        ));
    };
    let server_nonce = scram::random_nonce();
    let (users_db, secret, name) = (
        state.paths.users_db.clone(),
        *state.auth_secret,
        user.to_string(),
    );
    // sqlite is blocking: keep it off the async executor like the other ops.
    let ch = run_blocking("auth", id, move || {
        users::challenge(&users_db, &secret, &name)
    })
    .await?;
    session.pending = Some(Pending {
        username: user.to_string(),
        verifier: ch.verifier,
        role: ch.role,
        client_nonce,
        server_nonce: server_nonce.clone(),
    });
    Ok(AuthChallenge {
        scheme: scram::SCHEME.to_string(),
        salt: scram::b64(&ch.salt),
        m_kib: ch.params.m_kib,
        t: ch.params.t,
        p: ch.params.p,
        server_nonce: scram::b64(&server_nonce),
    })
}

/// Answer step 2: check the proof against the challenge, and give back the
/// signature that authenticates *us* to the client. `None` covers a wrong
/// password, an unknown account and an account with an unreadable record alike
/// — all three do the same work and get the same answer.
fn finish_exchange(
    purpose: Purpose,
    session: &mut Session,
    user: &str,
    proof: Option<&str>,
    server_nonce: Option<&str>,
) -> Option<([u8; 32], Pending)> {
    let pending = session.pending.take().filter(|p| p.username == user)?;
    let proof = scram::unb64_len(proof?, scram::KEY_LEN)?;
    // The client echoes our nonce: a proof from another exchange is refused
    // even before the check, so it cannot be replayed against a re-ordered
    // handshake.
    let echoed = server_nonce.and_then(|n| scram::unb64_len(n, scram::NONCE_LEN))?;
    if !scram::ct_eq(&echoed, &pending.server_nonce) {
        return None;
    }
    let transcript = scram::transcript(
        purpose,
        &pending.username,
        &pending.client_nonce,
        &pending.server_nonce,
        &session.channel_binding,
    );
    let signature = match &pending.verifier {
        Some(verifier) => verifier.verify(&proof, &transcript)?,
        // No such account: run the same check against a stand-in record so the
        // work done is the same, then refuse.
        None => {
            let stand_in = Verifier {
                params: KdfParams::DEFAULT,
                salt: vec![0u8; scram::SALT_LEN],
                stored_key: [0u8; scram::KEY_LEN],
                server_key: [0u8; scram::KEY_LEN],
            };
            let _ = stand_in.verify(&proof, &transcript);
            return None;
        }
    };
    Some((signature, pending))
}

fn too_many(wait: std::time::Duration) -> String {
    format!(
        "too many failed logins: retry in {}s",
        wait.as_secs().max(1)
    )
}

/// Two steps, neither of which carries the password:
///
/// 1. `username` + `client_nonce` -> `auth` (salt, Argon2id cost, server nonce);
/// 2. `username` + `client_proof` + `server_nonce` -> `role` + `server_proof`.
///
/// The client derives from its password and sends `ClientKey XOR HMAC(...)`, so
/// a server (or a log, or a `users.db` dump) never learns the password. Argon2
/// runs on the client, which is why a throttled name is refused before the
/// challenge: a locked account must not cost the honest client a derivation.
async fn op_login(req: Request, session: &mut Session, state: &ServerState) -> Response {
    let Some(username) = req.username else {
        return Response::err(req.id, "login requires username");
    };
    let id = req.id;
    if let Some(msg) = conn_budget_spent(session) {
        return Response::err(id, msg);
    }
    if let Some(wait) = state.login_throttle.check(&username) {
        return Response::err(id, too_many(wait));
    }

    // Step 2: the proof arrives.
    if req.client_proof.is_some() {
        let done = finish_exchange(
            scram::Purpose::Login,
            session,
            &username,
            req.client_proof.as_deref(),
            req.server_nonce.as_deref(),
        );
        let Some((signature, pending)) = done else {
            state.login_throttle.failure(&username);
            session.failures = session.failures.saturating_add(1);
            return Response::err(id, "invalid credentials");
        };
        state.login_throttle.success(&username);
        let role = pending.role;
        session.epoch = state.sessions.epoch(&pending.username);
        session.world = state.sessions.world();
        session.username = Some(pending.username);
        session.role = role;
        session.failures = 0;
        let mut r = Response::ok(id);
        r.role = role.map(|r| r.as_str().to_string());
        r.server_proof = Some(scram::b64(&signature));
        return r;
    }

    // Step 1: hand out the challenge.
    match start_exchange(id, &username, req.client_nonce.as_deref(), session, state).await {
        Ok(auth) => {
            let mut r = Response::ok(id);
            r.auth = Some(auth);
            r
        }
        Err(resp) => resp,
    }
}

/// Change a password: the one op that lets a Standard account write to the
/// Admin-only `#users` database.
///
/// Same challenge as a login, then the new record:
/// - a Standard account changes **its own** and proves the current password
///   (`client_nonce` -> challenge -> `client_proof`), because `write` on
///   `#users` is refused for it;
/// - an Admin may set **anyone's** (including its own) without proving
///   anything: it can already rewrite `#users` directly, so demanding proof
///   here would only add a way to lock itself out. An Admin that does send a
///   nonce gets the exchange anyway.
///
/// The new password arrives as a finished `new_verifier`, derived on the
/// client: the plaintext never reaches the server, which therefore cannot
/// enforce the length rule here (the CLI and `users add` do).
///
/// Deliberately bypasses `check_access`: that Admin-only gate on `#users` is
/// exactly what blocks self-service.
async fn op_passwd(req: Request, session: &mut Session, state: &ServerState) -> Response {
    let caller = match (&session.username, session.role) {
        (Some(username), Some(_)) => username.clone(),
        _ => return Response::err(req.id, "not authenticated: call login first"),
    };
    let id = req.id;
    if let Some(msg) = conn_budget_spent(session) {
        return Response::err(id, msg);
    }
    // The Admin shortcut is decided from the role the account has *now*:
    // `dispatch` read the row again on the way in, so a demotion since login
    // has already taken the shortcut away.
    let role = session.role.unwrap_or(Role::Standard);
    let target = req.username.clone().unwrap_or_else(|| caller.clone());
    let must_prove = !role.is_admin();
    if must_prove && target != caller {
        return Response::err(
            id,
            "forbidden: only Admin can change another user's password",
        );
    }
    // A login attempt on the caller either way: same throttle as `login`.
    let proving = must_prove || req.client_nonce.is_some() || req.client_proof.is_some();
    if proving && let Some(wait) = state.login_throttle.check(&caller) {
        return Response::err(id, too_many(wait));
    }

    // Step 1: nothing to write yet, ask for the proof.
    let Some(new_verifier) = req.new_verifier else {
        return match start_exchange(id, &caller, req.client_nonce.as_deref(), session, state).await
        {
            Ok(auth) => {
                let mut r = Response::ok(id);
                r.auth = Some(auth);
                r
            }
            Err(resp) => resp,
        };
    };

    if let Err(resp) = check_new_verifier(id, &new_verifier) {
        return resp;
    }
    let mut signature = None;
    if proving {
        if req.client_proof.is_none() {
            return Response::err(
                id,
                "passwd requires proof of the current password: start with client_nonce",
            );
        }
        let done = finish_exchange(
            scram::Purpose::Passwd,
            session,
            &caller,
            req.client_proof.as_deref(),
            req.server_nonce.as_deref(),
        );
        match done {
            // The role in the re-proved record must still be the one this
            // session holds: a promotion mid-connection does not carry over.
            Some((sig, pending)) if pending.role.map(|r| r.is_admin()) == Some(role.is_admin()) => {
                state.login_throttle.success(&caller);
                signature = Some(sig);
            }
            _ => {
                state.login_throttle.failure(&caller);
                session.failures = session.failures.saturating_add(1);
                return Response::err(id, "invalid credentials");
            }
        }
    }

    // The write carries a verifier, never a password: `#users` only ever
    // sees one.
    match state
        .writes
        .submit(
            "#users",
            "UPDATE users SET password_hash = ?1 WHERE username = ?2".to_string(),
            vec![serde_json::json!(new_verifier), serde_json::json!(target)],
        )
        .await
    {
        Ok(w) if w.rows_affected == 1 => {
            // A new verifier invalidates every other session opened with the
            // old one; this connection keeps its session, since it is the one
            // that just proved itself (or is an Admin acting on an account).
            let epoch = state.sessions.revoke(&target);
            if session.username.as_deref() == Some(target.as_str()) {
                session.epoch = epoch;
            }
            let mut r = Response::ok(id);
            // Same signature as a login: the caller proved itself, so it gets
            // the proof that the peer holds the verifier back.
            r.server_proof = signature.map(|s| scram::b64(&s));
            r
        }
        Ok(_) => Response::err(id, format!("no such user '{target}'")),
        Err(e) => Response::err(id, format!("{e:#}")),
    }
}

/// A verifier a client derived, checked before it becomes someone's stored
/// record. Both paths that take one (`passwd`, `user_add`) come through here.
///
/// It must parse — which already pins the salt to `SALT_LEN` and the cost to
/// the range above the floor — and carry exactly the cost this server writes
/// itself: a cheaper one would make a leaked `users.db` cheap to grind, an
/// expensive one would make every later login unmeterable work, and *any*
/// other one would be visible in the challenge a login gets back — which is
/// precisely what tells a real account from an unknown one.
fn check_new_verifier(id: u64, text: &str) -> Result<Verifier, Response> {
    let parsed =
        Verifier::parse(text).map_err(|e| Response::err(id, format!("new_verifier: {e}")))?;
    let want = KdfParams::DEFAULT;
    if parsed.params != want {
        return Err(Response::err(
            id,
            format!(
                "new_verifier: argon2id cost outside the accepted range \
                 (want m {}, t {}, p {}; use the client's own derivation)",
                want.m_kib, want.t, want.p
            ),
        ));
    }
    Ok(parsed)
}

/// Add an account. Admin-only, and the only way to create one over the
/// protocol: the client derives the verifier from the password, so — unlike
/// the raw `INSERT ... hash_password(?2)` this replaces — no password ever
/// reaches the server, not even from a trusted Admin.
async fn op_user_add(req: Request, session: &Session, state: &ServerState) -> Response {
    let id = req.id;
    if let Err(resp) = require_admin(&req, session) {
        return resp;
    }
    let Some(username) = req.username else {
        return Response::err(id, "user_add requires username");
    };
    let Some(role) = req.role.as_deref().and_then(Role::parse) else {
        return Response::err(id, "user_add requires role Standard or Admin");
    };
    let Some(verifier) = req.new_verifier else {
        return Response::err(
            id,
            "user_add requires new_verifier (derived from the password)",
        );
    };
    if let Err(resp) = check_new_verifier(id, &verifier) {
        return resp;
    }
    match state
        .writes
        .submit(
            "#users",
            "INSERT INTO users(username, password_hash, role) VALUES(?1, ?2, ?3)".to_string(),
            vec![
                serde_json::json!(username),
                serde_json::json!(verifier),
                serde_json::json!(role.as_str()),
            ],
        )
        .await
    {
        Ok(_) => Response::ok(id),
        // The username is the primary key: say which name collided rather
        // than surfacing SQLite's wording.
        Err(e) if format!("{e:#}").contains("UNIQUE") => {
            Response::err(id, format!("user '{username}' already exists"))
        }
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

/// A raw write on `#users` is an account change the server did not make, so it
/// cannot say *which* accounts it touched: end every session's cached role.
/// The connection that made the change carries on with the new epoch; anything
/// else logged in has to prove itself again.
fn end_sessions_after_users_write(db: &str, session: &mut Session, state: &ServerState) {
    if TinyPaths::is_users_alias(db) {
        session.world = state.sessions.revoke_all();
    }
}

async fn op_write(req: Request, session: &mut Session, state: &ServerState) -> Response {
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
            end_sessions_after_users_write(&db, session, state);
            let mut resp = Response::ok(req.id);
            resp.rows_affected = Some(w.rows_affected);
            resp.last_insert_rowid = Some(w.last_insert_rowid);
            resp
        }
        Err(e) => Response::err(req.id, format!("{e:#}")),
    }
}

async fn op_write_batch(req: Request, session: &mut Session, state: &ServerState) -> Response {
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
            end_sessions_after_users_write(&db, session, state);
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
    if TinyPaths::is_users_alias(&db) {
        // The restore replaces the file by rename: let go of the cached
        // read connection first (an open handle blocks the rename on Windows
        // and points at the old file everywhere).
        state.users_roles.release();
    }
    // Joins the DB's writer thread: must not run on the async executor.
    let res = run_blocking("db_restore", id, move || admin.restore(&db, &backup)).await;
    resolve(id, res, |undo| {
        let mut resp = Response::ok(id);
        resp.backup = undo.map(Box::new);
        resp
    })
}
