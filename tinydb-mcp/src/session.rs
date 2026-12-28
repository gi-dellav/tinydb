//! One tinydb connection per identity, opened lazily and reopened when it dies.
//!
//! `tinydb_proto_lib` is a strict request/response protocol on one socket, and
//! `login` costs an Argon2 verification on the server, so a session is kept and
//! reused rather than opened per tool call.
//!
//! Recovery policy: a connection-level failure ([`ClientError::Io`],
//! [`ClientError::Protocol`]) drops the session so the *next* call reconnects.
//! The failed operation is never retried — a write whose reply was lost may
//! already have committed.

use std::collections::HashMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use tinydb_client_lib::Client as RawClient;
use tinydb_client_lib::error::ClientError;
use tinydb_proto_lib::scram::ct_eq;
use tinydb_proto_lib::{Request, Response};

use crate::config::Target;

/// The stream [`RawClient::connect`] produces.
pub type NetClient = RawClient<tinydb_client_lib::Stream>;

#[derive(Clone, PartialEq, Eq)]
pub struct Identity {
    pub user: String,
    pub password: String,
}

impl std::fmt::Debug for Identity {
    /// The password never reaches a log, however this struct is printed: it is
    /// reachable from `Config`, `Tokens` and every error path.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Identity")
            .field("user", &self.user)
            .field("password", &"<redacted>")
            .finish()
    }
}

/// A live connection plus a label for which identity it belongs to.
pub enum Session {
    Tls(NetClient),
    #[cfg(test)]
    Fake(RawClient<tokio::io::DuplexStream>),
}

impl Session {
    async fn send(&mut self, req: Request) -> Result<Response, ClientError> {
        match self {
            Session::Tls(c) => c.send(req).await,
            #[cfg(test)]
            Session::Fake(c) => c.send(req).await,
        }
    }

    async fn login(&mut self, identity: &Identity) -> Result<String, ClientError> {
        match self {
            Session::Tls(c) => c.login(&identity.user, &identity.password).await,
            #[cfg(test)]
            Session::Fake(c) => c.login(&identity.user, &identity.password).await,
        }
    }

    pub async fn close(&mut self) {
        match self {
            Session::Tls(c) => {
                let _ = c.close().await;
            }
            #[cfg(test)]
            Session::Fake(c) => {
                let _ = c.close().await;
            }
        }
    }
}

/// How a [`Backend`] obtains a connection.
pub enum Connector {
    Tls,
    #[cfg(test)]
    Fake(Mutex<std::collections::VecDeque<RawClient<tokio::io::DuplexStream>>>),
}

struct Slot {
    /// Whose connection this is. Kept so lookups compare the credentials
    /// themselves — a hash of a password can collide with another password's,
    /// and sharing a `Slot` means sharing the connection that was logged in
    /// with it, i.e. acting as someone who never authenticated.
    identity: Identity,
    session: tokio::sync::Mutex<Option<Session>>,
    role: Mutex<Option<String>>,
    /// The clock reading when this slot was last handed out; the smallest one
    /// is evicted first when the cache is full.
    last_used: AtomicU64,
    /// When the live connection inside was opened, in ms on the backend's
    /// clock. See [`MAX_SESSION_AGE`].
    opened_ms: AtomicU64,
}

/// How long a logged-in connection is kept before it is closed and re-made.
///
/// tinydb ends its own sessions when an account changes, but a password
/// rotated out of band (another host, `tinydb-cli users passwd`, a restored
/// `users.db`) may never announce itself on this socket. Re-logging in every
/// window bounds how long a credential that no longer works can still be used.
/// One login per identity per window is a cost worth paying for that.
const MAX_SESSION_AGE: Duration = Duration::from_secs(30 * 60);

/// A poisoned lock is a bug somewhere else, not a reason to take every later
/// call down with it: what these locks guard is plain, always-valid state.
fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// New logins run at most this many at a time. Each one costs an Argon2id
/// derivation (64 MiB, three passes) on *this* machine, and in
/// `--auth password` mode the credentials come from whoever is calling: a
/// flood of made-up `USER:PASSWORD` pairs would otherwise pin memory and CPU
/// in proportion to the caller's concurrency, before tinydb ever sees them.
const MAX_CONCURRENT_LOGINS: usize = 4;

/// The slot for `identity`, matched on the credentials themselves: same user
/// with a different password is a different session, and no two identities can
/// be confused for each other by a hash collision.
fn find_slot<'a>(
    cache: &'a HashMap<String, Vec<std::sync::Arc<Slot>>>,
    identity: &Identity,
) -> Option<&'a std::sync::Arc<Slot>> {
    cache.get(&identity.user)?.iter().find(|slot| {
        ct_eq(
            slot.identity.password.as_bytes(),
            identity.password.as_bytes(),
        )
    })
}

fn slot_count(cache: &HashMap<String, Vec<std::sync::Arc<Slot>>>) -> usize {
    cache.values().map(Vec::len).sum()
}

pub struct Backend {
    target: Target,
    /// Slots per username: one user can be remembered with an old and a new
    /// password at once, and those are two different sessions.
    cache: Mutex<HashMap<String, Vec<std::sync::Arc<Slot>>>>,
    connector: Connector,
    connects: AtomicU64,
    clock: AtomicU64,
    /// Opens of live connections are stamped against this.
    epoch: std::time::Instant,
    max_session_age: Duration,
    /// Bounds concurrent dial + login (see [`MAX_CONCURRENT_LOGINS`]).
    logins: tokio::sync::Semaphore,
}

impl Backend {
    pub fn new(target: Target) -> Self {
        Self {
            target,
            cache: Mutex::new(HashMap::new()),
            connector: Connector::Tls,
            connects: AtomicU64::new(0),
            clock: AtomicU64::new(0),
            epoch: std::time::Instant::now(),
            max_session_age: MAX_SESSION_AGE,
            logins: tokio::sync::Semaphore::new(MAX_CONCURRENT_LOGINS),
        }
    }

    #[cfg(test)]
    pub fn with_fake(target: Target, clients: Vec<RawClient<tokio::io::DuplexStream>>) -> Self {
        Self {
            target,
            cache: Mutex::new(HashMap::new()),
            connector: Connector::Fake(Mutex::new(clients.into())),
            connects: AtomicU64::new(0),
            clock: AtomicU64::new(0),
            epoch: std::time::Instant::now(),
            max_session_age: MAX_SESSION_AGE,
            logins: tokio::sync::Semaphore::new(MAX_CONCURRENT_LOGINS),
        }
    }

    /// Tests that need a connection to expire without waiting 30 minutes.
    #[cfg(test)]
    pub fn with_max_session_age(mut self, age: Duration) -> Self {
        self.max_session_age = age;
        self
    }

    /// Milliseconds since this backend was created.
    fn now_ms(&self) -> u64 {
        self.epoch.elapsed().as_millis() as u64
    }

    /// Number of connections opened so far (tests assert reuse with it).
    pub fn connect_count(&self) -> u64 {
        self.connects.load(Ordering::Relaxed)
    }

    /// Number of identities currently remembered (capped by `max_sessions`).
    pub fn session_count(&self) -> usize {
        slot_count(&lock(&self.cache))
    }

    /// Role reported by the last successful login for this identity.
    pub fn role(&self, identity: &Identity) -> Option<String> {
        let slot = {
            let cache = lock(&self.cache);
            find_slot(&cache, identity).cloned()
        }?;
        lock(&slot.role).clone()
    }

    /// Run exactly one request as `identity`, connecting or reconnecting first
    /// if needed.
    pub async fn run(
        &self,
        identity: &Identity,
        req: Request,
        timeout: Duration,
    ) -> Result<Response, ClientError> {
        let (slot, evicted) = self.slot(identity);
        if let Some(old) = evicted {
            // The connection of the identity that just lost its slot: close it
            // cleanly unless that identity is mid-request (then the last handle
            // dropping closes the socket).
            let taken = match old.session.try_lock() {
                Ok(mut held) => held.take(),
                Err(_) => None,
            };
            if let Some(mut session) = taken {
                session.close().await;
            }
            self.forget_role(&old);
        }
        let mut guard = slot.session.lock().await;
        // A connection past the window is re-made, so a credential that stopped
        // working elsewhere stops working here too.
        let too_old = self
            .now_ms()
            .saturating_sub(slot.opened_ms.load(Ordering::Relaxed))
            >= self.max_session_age.as_millis() as u64;
        if guard.is_some() && too_old {
            if let Some(mut session) = guard.take() {
                session.close().await;
            }
            self.forget_role(&slot);
        }
        if guard.is_none() {
            // Connecting and logging in are two round-trips that a peer can
            // stall as long as it likes, so both live under one deadline: a
            // silent server must not hold this identity's slot forever.
            let opened = tokio::time::timeout(timeout, async {
                // Waiting for a permit is inside the deadline: a caller that
                // cannot get one must fail, not queue up for ever.
                let _permit = self
                    .logins
                    .acquire()
                    .await
                    .map_err(|_| ClientError::Protocol("login limiter closed".into()))?;
                self.dial(identity).await
            })
            .await;
            match opened {
                Ok(Ok((session, role))) => {
                    *lock(&slot.role) = Some(role);
                    *guard = Some(session);
                    slot.opened_ms.store(self.now_ms(), Ordering::Relaxed);
                }
                Ok(Err(e)) => {
                    self.forget_role(&slot);
                    return Err(e);
                }
                Err(_) => {
                    self.forget_role(&slot);
                    return Err(timed_out("handshake", timeout));
                }
            }
        }
        let Some(session) = guard.as_mut() else {
            return Err(ClientError::Protocol("session vanished mid-request".into()));
        };
        match tokio::time::timeout(timeout, session.send(req)).await {
            Ok(Ok(resp)) => Ok(resp),
            // The server answered: the connection is fine, report and keep it.
            Ok(Err(e)) => {
                if !e.is_session_alive() {
                    *guard = None;
                    self.forget_role(&slot);
                }
                Err(e)
            }
            // Timed out: the reply may still arrive, so the stream is unusable.
            Err(_) => {
                *guard = None;
                self.forget_role(&slot);
                Err(ClientError::Io(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    format!("tinydb did not answer within {}ms", timeout.as_millis()),
                )))
            }
        }
    }

    /// Close every live session. Best effort: used on shutdown.
    pub async fn close(&self) {
        let slots: Vec<std::sync::Arc<Slot>> = {
            let cache = lock(&self.cache);
            cache.values().flatten().cloned().collect()
        };
        for slot in slots {
            let mut guard = slot.session.lock().await;
            if let Some(mut session) = guard.take() {
                session.close().await;
            }
            // A closed session must not keep claiming the role it logged in
            // with: `server_status` would report an account that is gone.
            self.forget_role(&slot);
        }
    }

    fn forget_role(&self, slot: &Slot) {
        *lock(&slot.role) = None;
    }

    /// Get or create the slot for `identity`, plus the slot evicted to make
    /// room for it (the caller closes that one). At the cap the least recently
    /// used slot goes — one identity's arrival must not close everyone else's
    /// session.
    fn slot(&self, identity: &Identity) -> (std::sync::Arc<Slot>, Option<std::sync::Arc<Slot>>) {
        let now = self.clock.fetch_add(1, Ordering::Relaxed);
        let mut cache = lock(&self.cache);
        if let Some(slot) = find_slot(&cache, identity) {
            slot.last_used.store(now, Ordering::Relaxed);
            return (slot.clone(), None);
        }
        let mut evicted = None;
        if slot_count(&cache) >= self.target.max_sessions.max(1) {
            // Oldest slot in the whole cache, not just this user's: a cache
            // full of one user's rotated passwords must still make room.
            let mut victim: Option<(String, usize, u64)> = None;
            for (user, slots) in cache.iter() {
                for (i, slot) in slots.iter().enumerate() {
                    let used = slot.last_used.load(Ordering::Relaxed);
                    if victim.as_ref().is_none_or(|(_, _, best)| used < *best) {
                        victim = Some((user.clone(), i, used));
                    }
                }
            }
            let mut emptied: Option<String> = None;
            if let Some((user, i, _)) = victim
                && let Some(slots) = cache.get_mut(&user)
            {
                evicted = Some(slots.remove(i));
                if slots.is_empty() {
                    emptied = Some(user);
                }
            }
            if let Some(user) = emptied {
                cache.remove(&user);
            }
        }
        let slot = std::sync::Arc::new(Slot {
            identity: identity.clone(),
            session: tokio::sync::Mutex::new(None),
            role: Mutex::new(None),
            last_used: AtomicU64::new(now),
            opened_ms: AtomicU64::new(self.now_ms()),
        });
        cache
            .entry(identity.user.clone())
            .or_default()
            .push(slot.clone());
        (slot, evicted)
    }

    /// Connect and log in, yielding the live session and the role it settled
    /// on. The caller bounds this with a timeout.
    async fn dial(&self, identity: &Identity) -> Result<(Session, String), ClientError> {
        let mut session = self.open(identity).await?;
        let role = session.login(identity).await?;
        Ok((session, role))
    }

    async fn open(&self, _identity: &Identity) -> Result<Session, ClientError> {
        self.connects.fetch_add(1, Ordering::Relaxed);
        match &self.connector {
            Connector::Tls => {
                // `connect` includes the TCP and TLS handshakes; it has no
                // deadline of its own, so it lives inside the caller's.
                let client = RawClient::connect(
                    &self.target.host,
                    self.target.port,
                    (*self.target.tls).clone(),
                )
                .await
                .map_err(|e| ClientError::Io(std::io::Error::other(format!("{e:#}"))))?;
                Ok(Session::Tls(client))
            }
            #[cfg(test)]
            Connector::Fake(clients) => {
                let client = clients
                    .lock()
                    .unwrap()
                    .pop_front()
                    .ok_or_else(|| ClientError::Protocol("no fake connection left".into()))?;
                Ok(Session::Fake(client))
            }
        }
    }
}

fn timed_out(what: &str, timeout: Duration) -> ClientError {
    ClientError::Io(std::io::Error::new(
        std::io::ErrorKind::TimedOut,
        format!("{what} timed out after {}ms", timeout.as_millis()),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::sync::Arc;
    use tinydb_proto_lib::testing::FakeAccount;
    use tinydb_proto_lib::{OP_LOGIN, OP_STATS, OP_WRITE, decode_request, encode_response};
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    fn identity() -> Identity {
        Identity {
            user: "alice".into(),
            password: "pw".into(),
        }
    }

    fn target() -> Target {
        Target {
            host: "127.0.0.1".into(),
            port: 4777,
            tls: Arc::new(tinydb_client_lib::pinned::insecure_config()),
            credentials: None,
            max_sessions: 4,
        }
    }

    /// The passwords the scripted server accepts. One per connection is all a
    /// test uses; the rotation test names the second one.
    const PASSWORDS: &[&str] = &["pw", "rotated"];

    /// A scripted in-memory tinydb server: it answers `login` with `role`, then
    /// each entry of `replies` in order, recording every request it saw.
    fn script(
        role: &str,
        replies: Vec<Response>,
    ) -> (
        RawClient<tokio::io::DuplexStream>,
        tokio::task::JoinHandle<Vec<Request>>,
    ) {
        script_until_hangup(role, replies, false)
    }

    /// Like [`script`], but hangs up after the last scripted reply when
    /// `hangup` is set, which is how a peer drop looks to the client.
    fn script_until_hangup(
        role: &str,
        replies: Vec<Response>,
        hangup: bool,
    ) -> (
        RawClient<tokio::io::DuplexStream>,
        tokio::task::JoinHandle<Vec<Request>>,
    ) {
        let (client_side, server_side) = tokio::io::duplex(8192);
        let (mut rd, mut wr) = tokio::io::split(server_side);
        let role = role.to_string();
        let seen = tokio::spawn(async move {
            let mut lines = BufReader::new(&mut rd);
            let mut out = Vec::new();
            let mut pending = replies.into_iter();
            let mut logged_in = false;
            let mut account = FakeAccount::with_passwords(PASSWORDS).with_role(&role);
            loop {
                // Stop once every scripted reply is spent, so awaiting this
                // task terminates instead of blocking on a client that is
                // still (correctly) holding the connection open.
                if logged_in && pending.len() == 0 {
                    break;
                }
                let mut line = String::new();
                if lines.read_line(&mut line).await.unwrap_or(0) == 0 {
                    break;
                }
                let req = decode_request(line.trim_end()).unwrap();
                let mut reply = if req.op == OP_LOGIN {
                    // The proof is the second step: that is the login.
                    logged_in = req.client_proof.is_some();
                    match account.answer(&req, Response::ok(req.id)) {
                        Some(r) => r,
                        None => break,
                    }
                } else {
                    match pending.next() {
                        Some(r) => r,
                        None => break,
                    }
                };
                reply.id = req.id;
                out.push(req);
                if wr
                    .write_all(encode_response(&reply).unwrap().as_bytes())
                    .await
                    .is_err()
                {
                    break;
                }
                if hangup && pending.len() == 0 {
                    break;
                }
            }
            out
        });
        (RawClient::new(client_side), seen)
    }

    fn stats_req() -> Request {
        Request::new(OP_STATS)
    }

    #[tokio::test]
    async fn logs_in_once_and_reuses_the_session() {
        let (client, seen) = script("Admin", vec![Response::ok(0), Response::ok(0)]);
        let backend = Backend::with_fake(target(), vec![client]);
        let id = identity();

        backend
            .run(&id, stats_req(), Duration::from_secs(1))
            .await
            .unwrap();
        backend
            .run(&id, stats_req(), Duration::from_secs(1))
            .await
            .unwrap();

        assert_eq!(backend.connect_count(), 1, "one connection for both calls");
        assert_eq!(backend.role(&id).as_deref(), Some("Admin"));
        let seen = seen.await.unwrap();
        assert_eq!(
            seen.iter()
                .filter(|r| r.op == OP_LOGIN && r.client_proof.is_some())
                .count(),
            1,
            "one login exchange"
        );
        assert_eq!(seen.iter().filter(|r| r.op == OP_STATS).count(), 2);
    }

    #[tokio::test]
    async fn distinct_users_get_distinct_sessions() {
        let (a, a_seen) = script("Standard", vec![Response::ok(0)]);
        let (b, b_seen) = script("Admin", vec![Response::ok(0)]);
        let backend = Backend::with_fake(target(), vec![a, b]);
        let alice = identity();
        let bob = Identity {
            user: "bob".into(),
            password: "pw".into(),
        };

        backend
            .run(&alice, stats_req(), Duration::from_secs(1))
            .await
            .unwrap();
        backend
            .run(&bob, stats_req(), Duration::from_secs(1))
            .await
            .unwrap();

        assert_eq!(backend.connect_count(), 2);
        assert_eq!(backend.role(&alice).as_deref(), Some("Standard"));
        assert_eq!(backend.role(&bob).as_deref(), Some("Admin"));
        assert_eq!(a_seen.await.unwrap()[0].username.as_deref(), Some("alice"));
        assert_eq!(b_seen.await.unwrap()[0].username.as_deref(), Some("bob"));
    }

    #[tokio::test]
    async fn same_user_with_a_new_password_is_a_new_session() {
        let (a, _) = script("Standard", vec![Response::ok(0)]);
        let (b, _) = script("Standard", vec![Response::ok(0)]);
        let backend = Backend::with_fake(target(), vec![a, b]);

        backend
            .run(&identity(), stats_req(), Duration::from_secs(1))
            .await
            .unwrap();
        backend
            .run(
                &Identity {
                    user: "alice".into(),
                    password: "rotated".into(),
                },
                stats_req(),
                Duration::from_secs(1),
            )
            .await
            .unwrap();
        assert_eq!(backend.connect_count(), 2);
    }

    #[tokio::test]
    async fn a_server_error_keeps_the_session() {
        let (client, seen) = script(
            "Admin",
            vec![Response::err(0, "no such table: t"), Response::ok(0)],
        );
        let backend = Backend::with_fake(target(), vec![client]);
        let id = identity();

        let err = backend
            .run(&id, Request::new(OP_WRITE), Duration::from_secs(1))
            .await
            .unwrap_err();
        assert!(err.is_session_alive(), "{err}");
        assert_eq!(err.to_string(), "no such table: t");

        // The next call reuses the same connection: no second login.
        backend
            .run(&id, stats_req(), Duration::from_secs(1))
            .await
            .unwrap();
        assert_eq!(backend.connect_count(), 1);
        let seen = seen.await.unwrap();
        assert_eq!(
            seen.iter()
                .filter(|r| r.op == OP_LOGIN && r.client_proof.is_some())
                .count(),
            1,
            "one login exchange"
        );
    }

    #[tokio::test]
    async fn a_rejected_login_is_reported_and_not_retried() {
        let (client_side, server_side) = tokio::io::duplex(4096);
        tokio::spawn(async move {
            let mut lines = BufReader::new(server_side);
            let mut line = String::new();
            if lines.read_line(&mut line).await.unwrap_or(0) == 0 {
                return;
            }
            let req = decode_request(line.trim_end()).unwrap();
            let mut reply = Response::err(req.id, "invalid credentials");
            reply.id = req.id;
            let _ = lines
                .into_inner()
                .write_all(encode_response(&reply).unwrap().as_bytes())
                .await;
        });
        let backend = Backend::with_fake(target(), vec![RawClient::new(client_side)]);

        let err = backend
            .run(&identity(), stats_req(), Duration::from_secs(1))
            .await
            .unwrap_err();
        assert!(err.is_credentials_error(), "{err}");
        assert!(backend.role(&identity()).is_none());
        // The dead slot does not poison the next attempt with a stale role.
        assert_eq!(backend.connect_count(), 1);
    }

    #[tokio::test]
    async fn a_dead_connection_is_reopened_by_the_next_call() {
        // Peers that answer one request and then hang up.
        let (first, first_seen) = script_until_hangup("Admin", vec![Response::ok(0)], true);
        let (second, second_seen) = script("Admin", vec![Response::ok(0)]);
        let backend = Backend::with_fake(target(), vec![first, second]);
        let id = identity();

        backend
            .run(&id, stats_req(), Duration::from_secs(1))
            .await
            .unwrap();
        first_seen.await.unwrap();

        let err = backend
            .run(&id, stats_req(), Duration::from_secs(1))
            .await
            .unwrap_err();
        assert!(!err.is_session_alive(), "{err}");

        backend
            .run(&id, stats_req(), Duration::from_secs(1))
            .await
            .unwrap();
        assert_eq!(backend.connect_count(), 2, "second connection was opened");
        let second_seen = second_seen.await.unwrap();
        assert_eq!(second_seen[0].op, OP_LOGIN);
        assert_eq!(backend.role(&id).as_deref(), Some("Admin"));
    }

    #[tokio::test]
    async fn a_hung_server_times_out_and_drops_the_session() {
        let (client_side, server_side) = tokio::io::duplex(4096);
        tokio::spawn(async move {
            let (rd, mut wr) = tokio::io::split(server_side);
            let mut lines = BufReader::new(rd);
            let mut account = FakeAccount::new("pw").with_role("Admin");
            // Answer the login exchange, then never answer again.
            loop {
                let mut line = String::new();
                if lines.read_line(&mut line).await.unwrap_or(0) == 0 {
                    return;
                }
                let req = decode_request(line.trim_end()).unwrap();
                if req.op != OP_LOGIN {
                    break;
                }
                let reply = account
                    .answer(&req, Response::ok(req.id))
                    .unwrap_or_else(|| Response::err(req.id, "invalid credentials"));
                if wr
                    .write_all(encode_response(&reply).unwrap().as_bytes())
                    .await
                    .is_err()
                {
                    return;
                }
            }
            std::future::pending::<()>().await;
        });
        let backend = Backend::with_fake(target(), vec![RawClient::new(client_side)]);

        let err = backend
            .run(&identity(), stats_req(), Duration::from_millis(50))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("did not answer"), "{err}");
        assert!(!err.is_session_alive());
    }

    #[tokio::test]
    async fn query_params_are_forwarded_bound() {
        let mut ok = Response::ok(0);
        ok.columns = Some(vec!["n".into()]);
        ok.rows = Some(vec![vec![json!(1)]]);
        let (client, seen) = script("Admin", vec![ok]);
        let backend = Backend::with_fake(target(), vec![client]);

        let mut req = Request::new(tinydb_proto_lib::OP_READ);
        req.db = Some("shop".into());
        req.sql = Some("SELECT ?1".into());
        req.params = Some(vec![json!("x' OR 1=1 --")]);
        let resp = backend
            .run(&identity(), req, Duration::from_secs(1))
            .await
            .unwrap();
        assert_eq!(resp.rows.unwrap()[0][0], json!(1));

        let seen = seen.await.unwrap();
        let read = seen
            .iter()
            .find(|r| r.op == tinydb_proto_lib::OP_READ)
            .unwrap();
        assert_eq!(read.params.as_ref().unwrap()[0], json!("x' OR 1=1 --"));
    }

    #[tokio::test]
    async fn closing_the_backend_drops_every_session() {
        // Two identities, one connection each, then a clean shutdown: the next
        // call must log in again rather than reuse a closed socket.
        let (a, _) = script("Admin", vec![Response::ok(0), Response::ok(0)]);
        let (b, _) = script("Standard", vec![Response::ok(0)]);
        let (a_again, _) = script("Admin", vec![Response::ok(0)]);
        let (b_again, _) = script("Standard", vec![Response::ok(0)]);
        let backend = Backend::with_fake(target(), vec![a, b, a_again, b_again]);
        let alice = identity();
        let bob = Identity {
            user: "bob".into(),
            password: "pw".into(),
        };

        backend
            .run(&alice, stats_req(), Duration::from_secs(1))
            .await
            .unwrap();
        backend
            .run(&bob, stats_req(), Duration::from_secs(1))
            .await
            .unwrap();
        assert_eq!(backend.connect_count(), 2);
        assert_eq!(backend.role(&alice).as_deref(), Some("Admin"));
        assert_eq!(backend.role(&bob).as_deref(), Some("Standard"));

        backend.close().await;

        backend
            .run(&alice, stats_req(), Duration::from_secs(1))
            .await
            .unwrap();
        backend
            .run(&bob, stats_req(), Duration::from_secs(1))
            .await
            .unwrap();
        assert_eq!(backend.connect_count(), 4, "both sessions were reopened");
    }

    #[tokio::test]
    async fn closing_an_idle_backend_is_a_no_op() {
        let backend = Backend::with_fake(target(), vec![]);
        backend.close().await;
        backend.close().await;
        assert_eq!(backend.connect_count(), 0);
    }

    #[tokio::test]
    async fn a_backend_without_a_connection_to_hand_out_says_so() {
        let backend = Backend::with_fake(target(), vec![]);
        let err = backend
            .run(&identity(), stats_req(), Duration::from_secs(1))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("no fake connection left"), "{err}");
        assert!(backend.role(&identity()).is_none());
    }

    #[test]
    fn session_cache_is_capped() {
        let backend = Backend::with_fake(target(), vec![]);
        for i in 0..10 {
            backend.slot(&Identity {
                user: format!("u{i}"),
                password: "pw".into(),
            });
        }
        assert!(slot_count(&lock(&backend.cache)) <= 4);
    }

    #[tokio::test]
    async fn two_passwords_for_one_user_are_two_sessions() {
        // The cache is keyed by user, so the password must be compared, not
        // hashed into a key: sharing a slot would let one password answer with
        // the connection another one logged in with.
        let (a, _) = script("Standard", vec![Response::ok(0)]);
        let (b, _) = script("Admin", vec![Response::ok(0)]);
        let backend = Backend::with_fake(target(), vec![a, b]);
        let old = identity();
        let new = Identity {
            user: "alice".into(),
            password: "rotated".into(),
        };

        backend
            .run(&old, stats_req(), Duration::from_secs(1))
            .await
            .unwrap();
        backend
            .run(&new, stats_req(), Duration::from_secs(1))
            .await
            .unwrap();
        assert_eq!(backend.session_count(), 2, "one slot each, no sharing");
        assert_eq!(backend.role(&old).as_deref(), Some("Standard"));
        assert_eq!(backend.role(&new).as_deref(), Some("Admin"));
    }

    #[tokio::test]
    async fn a_connection_past_its_window_logs_in_again() {
        let (first, _) = script("Admin", vec![Response::ok(0)]);
        let (second, second_seen) = script("Admin", vec![Response::ok(0)]);
        let backend = Backend::with_fake(target(), vec![first, second])
            .with_max_session_age(Duration::from_millis(0));
        let id = identity();

        for _ in 0..2 {
            backend
                .run(&id, stats_req(), Duration::from_secs(1))
                .await
                .unwrap();
        }
        assert_eq!(backend.connect_count(), 2, "the stale session was replaced");
        assert_eq!(
            second_seen.await.unwrap()[0].op,
            tinydb_proto_lib::OP_LOGIN,
            "the new connection logged in on its own"
        );
    }

    #[test]
    fn the_least_recently_used_identity_is_evicted_at_the_cap() {
        let backend = Backend::with_fake(target(), vec![]);
        let ids: Vec<Identity> = (0..5)
            .map(|i| Identity {
                user: format!("u{i}"),
                password: "pw".into(),
            })
            .collect();
        for id in &ids[..4] {
            backend.slot(id);
        }
        // Touching the first makes the second the oldest.
        backend.slot(&ids[0]);
        backend.slot(&ids[4]);

        let cache = lock(&backend.cache);
        assert_eq!(slot_count(&cache), 4, "the cap still holds");
        assert!(cache.contains_key(&ids[0].user), "recently used survived");
        assert!(!cache.contains_key(&ids[1].user), "only the oldest left");
        assert!(cache.contains_key(&ids[2].user));
        assert!(cache.contains_key(&ids[3].user));
        assert!(cache.contains_key(&ids[4].user));
    }

    #[tokio::test]
    async fn a_login_that_never_answers_times_out_and_frees_the_slot() {
        // A peer that accepts the connection and answers nothing: the
        // challenge round-trip is outside `send`, so it needs its own deadline.
        let (silent_client, silent_server) = tokio::io::duplex(4096);
        tokio::spawn(async move {
            let _open = silent_server;
            std::future::pending::<()>().await;
        });
        let (good, _) = script("Admin", vec![Response::ok(0)]);
        let backend = Backend::with_fake(target(), vec![RawClient::new(silent_client), good]);
        let id = identity();

        let err = backend
            .run(&id, stats_req(), Duration::from_millis(50))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("handshake timed out"), "{err}");
        assert!(backend.role(&id).is_none());

        // The slot was released, so the next call dials the second connection.
        backend
            .run(&id, stats_req(), Duration::from_secs(1))
            .await
            .unwrap();
        assert_eq!(backend.connect_count(), 2);
        assert_eq!(backend.role(&id).as_deref(), Some("Admin"));
    }

    #[tokio::test]
    async fn closing_the_backend_forgets_the_roles_it_reported() {
        let (client, _) = script("Admin", vec![Response::ok(0)]);
        let backend = Backend::with_fake(target(), vec![client]);
        let id = identity();
        backend
            .run(&id, stats_req(), Duration::from_secs(1))
            .await
            .unwrap();
        assert_eq!(backend.role(&id).as_deref(), Some("Admin"));

        backend.close().await;
        assert!(
            backend.role(&id).is_none(),
            "a closed session must not keep reporting the role it logged in with"
        );
        assert_eq!(backend.session_count(), 1, "the slot is still remembered");
    }
}
