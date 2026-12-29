//! One connection, login once, newline-delimited JSON RPC.
//!
//! Generic over the stream: [`Client::connect`] wires TCP + TLS, while
//! [`Client::new`] accepts any `AsyncRead + AsyncWrite` (unix socket, in-memory
//! pipe in tests, a different TLS stack in another client).

use crate::error::ClientError;
use anyhow::Context;
use serde_json::Value;
use tinydb_proto_lib::scram::{self, KdfParams, Proof};
use tinydb_proto_lib::{
    OP_DB_BACKUP, OP_DB_BACKUP_DELETE, OP_DB_BACKUPS, OP_DB_CREATE, OP_DB_DROP, OP_DB_LIST,
    OP_DB_RESTORE, OP_LOGIN, OP_PASSWD, OP_STATS, OP_USER_ADD, OP_WRITE_BATCH, Request, Response,
    decode_response, encode_request,
};
use tokio::io::{
    AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader, Lines, ReadHalf, WriteHalf,
};

/// The stream [`Client::connect`] produces.
pub type Stream = tokio_rustls::client::TlsStream<tokio::net::TcpStream>;

pub struct Client<S = Stream> {
    reader: Lines<BufReader<ReadHalf<S>>>,
    writer: WriteHalf<S>,
    next_id: u64,
    /// The account this connection logged in as. A password change proves the
    /// caller's password, and the proof is bound to the caller's name.
    user: Option<String>,
    /// The TLS channel binding mixed into every proof transcript: keying
    /// material exported from the session `connect` established. Empty only
    /// when the stream was not made by `connect` (there is no session to bind
    /// to), and a real server refuses a proof that omits it.
    channel_binding: Vec<u8>,
}

/// A challenge we asked for, and can prove an answer to.
struct Exchange {
    transcript: Vec<u8>,
    params: KdfParams,
    salt: Vec<u8>,
    server_nonce: String,
}

impl Exchange {
    /// Derive the proof. Argon2 (64 MiB, ~150ms) must not run on the executor:
    /// this client also drives an MCP server's connections.
    async fn prove(&self, password: &str) -> Result<Proof, ClientError> {
        let (password, salt, params) = (password.to_string(), self.salt.clone(), self.params);
        let prover = blocking(move || scram::Prover::new(&password, &salt, params))
            .await?
            .map_err(|e| ClientError::Auth {
                message: format!("cannot derive the login proof: {e}"),
            })?;
        Ok(prover.prove(&self.transcript))
    }

    /// Mutual authentication: the signature is HMAC over the transcript under
    /// the account's `ServerKey`, which only a peer holding the stored verifier
    /// can produce. Without it, anyone who can answer as a server gets the
    /// role it claims to have granted.
    fn check_server(&self, resp: &Response, proof: &Proof) -> Result<(), ClientError> {
        let got = resp
            .server_proof
            .as_deref()
            .and_then(|s| scram::unb64_len(s, scram::KEY_LEN))
            .unwrap_or_default();
        if !scram::ct_eq(&got, &proof.server_signature) {
            return Err(ClientError::Auth {
                message: "server did not prove it holds the account's verifier".to_string(),
            });
        }
        Ok(())
    }
}

/// Run a slow, CPU-bound closure off the async executor.
async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> T + Send + 'static,
) -> Result<T, ClientError> {
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| ClientError::Protocol(format!("auth task failed: {e}")))
}

impl<S: AsyncRead + AsyncWrite + Unpin> Client<S> {
    /// Wrap an already-connected stream.
    pub fn new(stream: S) -> Self {
        let (reader, writer) = tokio::io::split(stream);
        Self {
            reader: BufReader::new(reader).lines(),
            writer,
            next_id: 1,
            user: None,
            channel_binding: Vec::new(),
        }
    }

    /// Log in by proving the password: the password itself never goes on the
    /// wire, and the server has to prove it holds the account's verifier before
    /// its `role` is believed.
    pub async fn login(&mut self, user: &str, password: &str) -> Result<String, ClientError> {
        let exchange = self.challenge(OP_LOGIN, Some(user), user).await?;
        let proof = exchange.prove(password).await?;
        let mut req = Request::new(OP_LOGIN);
        req.username = Some(user.to_string());
        req.client_proof = Some(scram::b64(&proof.client_proof));
        req.server_nonce = Some(exchange.server_nonce.clone());
        let resp = self.send(req).await?;
        exchange.check_server(&resp, &proof)?;
        let role = resp.role.ok_or_else(|| ClientError::Auth {
            message: "login response missing role".to_string(),
        })?;
        self.user = Some(user.to_string());
        Ok(role)
    }

    /// Change a password. `current` proves a self-service change (a Standard
    /// account must give it); `None` is an Admin reset, which needs no proof.
    /// The new password is turned into a verifier here, so it never leaves the
    /// process either.
    pub async fn passwd(
        &mut self,
        target: Option<&str>,
        current: Option<&str>,
        new_password: &str,
    ) -> Result<Response, ClientError> {
        let new_password = new_password.to_string();
        let new_verifier = self.derive_verifier(new_password).await?;
        let exchange = match current {
            Some(password) => {
                // The proof names the caller, which is who we logged in as.
                let who = self.user.clone().ok_or_else(|| ClientError::Auth {
                    message: "not logged in: call login first".to_string(),
                })?;
                let exchange = self.challenge(OP_PASSWD, target, &who).await?;
                let proof = exchange.prove(password).await?;
                Some((exchange, proof))
            }
            None => None,
        };
        let mut req = Request::new(OP_PASSWD);
        req.username = target.map(str::to_string);
        req.new_verifier = Some(new_verifier);
        if let Some((exchange, proof)) = &exchange {
            req.client_proof = Some(scram::b64(&proof.client_proof));
            req.server_nonce = Some(exchange.server_nonce.clone());
        }
        let resp = self.send(req).await?;
        if let Some((exchange, proof)) = &exchange {
            exchange.check_server(&resp, proof)?;
        }
        Ok(resp)
    }

    /// Add an account (Admin only). Like `passwd`, the password becomes a
    /// verifier here: the server never receives one.
    pub async fn user_add(
        &mut self,
        username: &str,
        role: &str,
        password: &str,
    ) -> Result<Response, ClientError> {
        let new_verifier = self.derive_verifier(password.to_string()).await?;
        let mut req = Request::new(OP_USER_ADD);
        req.username = Some(username.to_string());
        req.role = Some(role.to_string());
        req.new_verifier = Some(new_verifier);
        self.send(req).await
    }

    /// Turn a password into the verifier the server stores. Argon2 runs here —
    /// on the only side that ever holds the plaintext — and off the executor.
    async fn derive_verifier(&self, password: String) -> Result<String, ClientError> {
        if password.chars().count() < tinydb_proto_lib::MIN_PASSWORD_LEN {
            return Err(ClientError::Auth {
                message: format!(
                    "password must be at least {} characters",
                    tinydb_proto_lib::MIN_PASSWORD_LEN
                ),
            });
        }
        blocking(move || scram::new_verifier(&password))
            .await?
            .map_err(|e| ClientError::Auth {
                message: format!("cannot derive the new verifier: {e}"),
            })
    }

    /// Step 1 of a proof exchange: ask for the challenge. `req_user` is what
    /// goes in the request (the target of a password change); `caller` is the
    /// account whose verifier the server answers with, which is what the
    /// transcript names.
    async fn challenge(
        &mut self,
        op: &str,
        req_user: Option<&str>,
        caller: &str,
    ) -> Result<Exchange, ClientError> {
        // Taken from the op itself: the request that goes out is this op, so the
        // purpose in the transcript cannot disagree with the one the server
        // builds for the same exchange.
        let purpose = if op == OP_PASSWD {
            scram::Purpose::Passwd
        } else {
            scram::Purpose::Login
        };
        let client_nonce = scram::random_nonce();
        let mut req = Request::new(op);
        req.username = req_user.map(str::to_string);
        req.client_nonce = Some(scram::b64(&client_nonce));
        let resp = self.send(req).await?;
        let auth = resp.auth.ok_or_else(|| {
            ClientError::Protocol("server answered without a challenge".to_string())
        })?;
        if auth.scheme != scram::SCHEME {
            return Err(ClientError::Protocol(format!(
                "unsupported auth scheme '{}'",
                auth.scheme
            )));
        }
        // Decoded at exactly the length a challenge must have: an over-long
        // field is refused by its size, before anything is allocated.
        let salt = scram::unb64_len(&auth.salt, scram::SALT_LEN).ok_or_else(|| {
            ClientError::Protocol(format!(
                "challenge salt is not {} bytes of base64url",
                scram::SALT_LEN
            ))
        })?;
        let server_nonce =
            scram::unb64_len(&auth.server_nonce, scram::NONCE_LEN).ok_or_else(|| {
                ClientError::Protocol(format!(
                    "challenge nonce is not {} bytes of base64url",
                    scram::NONCE_LEN
                ))
            })?;
        // Deriving is the expensive part, and it happens before the server has
        // proved anything: refuse a cost we cannot afford rather than follow it.
        let params = KdfParams {
            m_kib: auth.m_kib,
            t: auth.t,
            p: auth.p,
        };
        if !params.is_affordable() {
            return Err(ClientError::Protocol(format!(
                "challenge asks for argon2id cost m={}, t={}, p={}",
                params.m_kib, params.t, params.p
            )));
        }
        Ok(Exchange {
            transcript: scram::transcript(
                purpose,
                caller,
                &client_nonce,
                &server_nonce,
                &self.channel_binding,
            ),
            params,
            salt,
            server_nonce: auth.server_nonce,
        })
    }

    /// `read`/`write` with bound `?` params (never string interpolation).
    pub async fn query(
        &mut self,
        op: &str,
        db: &str,
        sql: &str,
        params: &[Value],
    ) -> Result<Response, ClientError> {
        let mut req = Request::new(op);
        req.db = Some(db.to_string());
        req.sql = Some(sql.to_string());
        if !params.is_empty() {
            req.params = Some(params.to_vec());
        }
        self.send(req).await
    }

    /// Atomic multi-statement write. `params` bind to every statement.
    pub async fn batch(
        &mut self,
        db: &str,
        sqls: &[String],
        params: &[Value],
    ) -> Result<Response, ClientError> {
        let mut req = Request::new(OP_WRITE_BATCH);
        req.db = Some(db.to_string());
        req.sqls = Some(sqls.to_vec());
        if !params.is_empty() {
            req.params = Some(params.to_vec());
        }
        self.send(req).await
    }

    pub async fn stats(&mut self) -> Result<Response, ClientError> {
        self.send(Request::new(OP_STATS)).await
    }

    pub async fn db_list(&mut self) -> Result<Response, ClientError> {
        self.send(Request::new(OP_DB_LIST)).await
    }

    pub async fn db_create(&mut self, db: &str) -> Result<Response, ClientError> {
        let mut req = Request::new(OP_DB_CREATE);
        req.db = Some(db.to_string());
        self.send(req).await
    }

    pub async fn db_drop(&mut self, db: &str) -> Result<Response, ClientError> {
        let mut req = Request::new(OP_DB_DROP);
        req.db = Some(db.to_string());
        self.send(req).await
    }

    /// Take a server-side snapshot of `db`.
    pub async fn db_backup(&mut self, db: &str) -> Result<Response, ClientError> {
        let mut req = Request::new(OP_DB_BACKUP);
        req.db = Some(db.to_string());
        self.send(req).await
    }

    /// List snapshots, of one database or (`None`) of all of them.
    pub async fn db_backups(&mut self, db: Option<&str>) -> Result<Response, ClientError> {
        let mut req = Request::new(OP_DB_BACKUPS);
        req.db = db.map(str::to_string);
        self.send(req).await
    }

    pub async fn db_backup_delete(
        &mut self,
        db: &str,
        backup: &str,
    ) -> Result<Response, ClientError> {
        let mut req = Request::new(OP_DB_BACKUP_DELETE);
        req.db = Some(db.to_string());
        req.backup = Some(backup.to_string());
        self.send(req).await
    }

    /// Replace `db` with snapshot `backup` (destructive).
    pub async fn db_restore(&mut self, db: &str, backup: &str) -> Result<Response, ClientError> {
        let mut req = Request::new(OP_DB_RESTORE);
        req.db = Some(db.to_string());
        req.backup = Some(backup.to_string());
        self.send(req).await
    }

    /// Send one request, assigning the correlation id here so callers never
    /// hand-manage it. Fails if the server reports an error.
    pub async fn send(&mut self, mut req: Request) -> Result<Response, ClientError> {
        let id = self.alloc_id();
        let is_login = req.op == OP_LOGIN;
        req.id = id;
        let frame = encode_request(&req)
            .map_err(|e| ClientError::Protocol(format!("encoding request: {e}")))?;
        self.writer
            .write_all(frame.as_bytes())
            .await
            .map_err(ClientError::Io)?;
        let line = self
            .reader
            .next_line()
            .await
            .map_err(ClientError::Io)?
            .ok_or_else(|| ClientError::Protocol("server closed connection".to_string()))?;
        let resp = decode_response(&line)
            .map_err(|e| ClientError::Protocol(format!("invalid server response: {e}")))?;
        if resp.id != id {
            return Err(ClientError::Protocol(format!(
                "response id mismatch (want {id}, got {})",
                resp.id
            )));
        }
        if !resp.ok {
            let message = resp.error.unwrap_or_else(|| "unknown error".to_string());
            // A rejected login is a credentials problem, not a connection one.
            return Err(if is_login {
                ClientError::Auth { message }
            } else {
                ClientError::Server { message }
            });
        }
        Ok(resp)
    }

    /// Send TLS `close_notify` and close the socket, so the server records a
    /// clean shutdown rather than an unexpected EOF.
    pub async fn close(&mut self) -> Result<(), ClientError> {
        self.writer.shutdown().await.map_err(ClientError::Io)?;
        Ok(())
    }

    fn alloc_id(&mut self) -> u64 {
        let id = self.next_id;
        self.next_id += 1;
        id
    }
}

impl Client<Stream> {
    /// Connect over TCP + TLS. `tls` normally comes from
    /// `pinned::PinnedCert::client_config()`.
    pub async fn connect(host: &str, port: u16, tls: rustls::ClientConfig) -> anyhow::Result<Self> {
        connect(host, port, tls).await
    }
}

pub async fn connect(
    host: &str,
    port: u16,
    tls: rustls::ClientConfig,
) -> anyhow::Result<Client<Stream>> {
    let connector = tokio_rustls::TlsConnector::from(std::sync::Arc::new(tls));
    let stream = tokio::net::TcpStream::connect((host, port))
        .await
        .with_context(|| format!("connect to {host}:{port}"))?;
    let server_name = host
        .to_string()
        .try_into()
        .map_err(|_| anyhow::anyhow!("invalid host name '{host}'"))?;
    let tls = connector
        .connect(server_name, stream)
        .await
        .context("TLS handshake")?;
    // The channel binding both sides derive: exported from the session's own
    // secrets, so a relay between two TLS connections cannot forward a proof.
    let channel_binding = tls
        .get_ref()
        .1
        .export_keying_material([0u8; scram::BINDING_LEN], scram::EXPORTER_LABEL, None)
        .context("export the TLS channel binding")?
        .to_vec();
    let mut client = Client::new(tls);
    client.channel_binding = channel_binding;
    Ok(client)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use tinydb_proto_lib::testing::FakeAccount;
    use tinydb_proto_lib::{
        OP_LOGIN, OP_PASSWD, OP_READ, OP_WRITE, decode_request, encode_request, encode_response,
    };

    /// A client plus a tiny in-memory server that answers the login exchange
    /// for `password` like a real one, then each entry of `replies` in order,
    /// handing back the requests it saw.
    fn pair(
        replies: Vec<Response>,
    ) -> (
        Client<tokio::io::DuplexStream>,
        tokio::task::JoinHandle<Vec<Request>>,
    ) {
        pair_for("pw", replies)
    }

    fn pair_for(
        password: &'static str,
        replies: Vec<Response>,
    ) -> (
        Client<tokio::io::DuplexStream>,
        tokio::task::JoinHandle<Vec<Request>>,
    ) {
        let (client_side, server_side) = tokio::io::duplex(4096);
        let (mut rd, mut wr) = tokio::io::split(server_side);
        let seen = tokio::spawn(async move {
            let mut lines = BufReader::new(&mut rd);
            let mut out = Vec::new();
            let mut pending = replies.into_iter();
            let mut account = FakeAccount::new(password);
            let mut mid_login = false;
            loop {
                // Stop once the script is spent and no login is half-done, so
                // the task ends instead of blocking on an open pipe.
                if pending.len() == 0 && !mid_login {
                    break;
                }
                let mut line = String::new();
                if lines.read_line(&mut line).await.unwrap() == 0 {
                    break;
                }
                let req = decode_request(line.trim_end()).unwrap();
                let reply = if req.op == OP_LOGIN || req.op == OP_PASSWD {
                    // Step 1 costs no scripted reply; step 2 takes one.
                    mid_login = req.client_proof.is_none();
                    let canned = match mid_login {
                        true => Response::ok(req.id),
                        false => pending.next().unwrap_or_else(|| Response::ok(req.id)),
                    };
                    match account.answer(&req, canned) {
                        Some(r) => r,
                        None => break,
                    }
                } else {
                    match pending.next() {
                        Some(r) => r,
                        None => break,
                    }
                };
                out.push(req);
                wr.write_all(encode_response(&reply).unwrap().as_bytes())
                    .await
                    .unwrap();
            }
            out
        });
        (Client::new(client_side), seen)
    }

    #[tokio::test]
    async fn query_assigns_ids_and_returns_rows() {
        let mut ok = Response::ok(1);
        ok.columns = Some(vec!["n".into()]);
        ok.rows = Some(vec![vec![json!(1)]]);
        ok.row_count = Some(1);
        let (mut client, server) = pair(vec![ok]);

        let resp = client
            .query(OP_READ, "shop", "SELECT 1", &[])
            .await
            .unwrap();
        assert_eq!(resp.rows.unwrap(), vec![vec![json!(1)]]);

        let seen = server.await.unwrap();
        assert_eq!(seen[0].id, 1, "the client owns the correlation id");
        assert_eq!(seen[0].op, OP_READ);
        assert_eq!(seen[0].db.as_deref(), Some("shop"));
        // No params -> field omitted, so old servers see the old shape.
        assert!(seen[0].params.is_none());
    }

    #[tokio::test]
    async fn params_are_sent_bound_not_interpolated() {
        let (mut client, server) = pair(vec![Response::ok(1)]);
        let params = vec![json!("a'; DROP TABLE t; --")];
        client
            .query(OP_WRITE, "shop", "INSERT INTO t VALUES(?1)", &params)
            .await
            .unwrap();
        let seen = server.await.unwrap();
        assert_eq!(seen[0].sql.as_deref(), Some("INSERT INTO t VALUES(?1)"));
        assert_eq!(seen[0].params.clone().unwrap(), params);
    }

    #[tokio::test]
    async fn login_returns_the_role() {
        let mut ok = Response::ok(1);
        ok.role = Some("Admin".into());
        let (mut client, server) = pair(vec![ok]);
        assert_eq!(client.login("alice", "pw").await.unwrap(), "Admin");
        let seen = server.await.unwrap();
        assert_eq!(seen[0].op, OP_LOGIN);
        assert_eq!(seen[0].username.as_deref(), Some("alice"));
    }

    #[tokio::test]
    async fn login_without_role_is_an_error() {
        let (mut client, _server) = pair(vec![Response::ok(1)]);
        let err = client.login("alice", "pw").await.unwrap_err().to_string();
        assert!(err.contains("missing role"), "{err}");
    }

    #[tokio::test]
    async fn server_errors_become_client_errors() {
        let (mut client, _server) = pair(vec![Response::err(
            1,
            "not authenticated: call login first",
        )]);
        let err = client.stats().await.unwrap_err().to_string();
        assert!(err.contains("not authenticated"), "{err}");
    }

    #[tokio::test]
    async fn mismatched_id_is_rejected() {
        // Server answers with the wrong correlation id: never trust it.
        let (mut client, _server) = pair(vec![Response::ok(99)]);
        let err = client.db_list().await.unwrap_err().to_string();
        assert!(err.contains("response id mismatch"), "{err}");
    }

    #[tokio::test]
    async fn peer_that_closes_before_replying_is_an_error() {
        let (client_side, server_side) = tokio::io::duplex(4096);
        // Read the request, then hang up without answering.
        tokio::spawn(async move {
            let mut line = String::new();
            let _ = BufReader::new(server_side).read_line(&mut line).await;
        });
        let mut client = Client::new(client_side);
        let err = client.stats().await.unwrap_err().to_string();
        assert!(err.contains("server closed connection"), "{err}");
    }

    #[tokio::test]
    async fn peer_that_is_already_gone_is_an_error() {
        let (client_side, server_side) = tokio::io::duplex(64);
        drop(server_side);
        let mut client = Client::new(client_side);
        // The write itself fails; the point is that it is never a silent hang.
        assert!(client.stats().await.is_err());
    }

    #[tokio::test]
    async fn batch_sends_statements_and_shared_params() {
        let mut ok = Response::ok(1);
        ok.statements = Some(2);
        let (mut client, server) = pair(vec![ok]);
        let sqls = vec![
            "INSERT INTO t VALUES(1)".to_string(),
            "INSERT INTO t VALUES(2)".to_string(),
        ];
        let resp = client.batch("shop", &sqls, &[json!(7)]).await.unwrap();
        assert_eq!(resp.statements, Some(2));
        let seen = server.await.unwrap();
        assert_eq!(seen[0].op, OP_WRITE_BATCH);
        assert_eq!(seen[0].sqls.clone().unwrap().len(), 2);
        assert_eq!(seen[0].params.clone().unwrap(), vec![json!(7)]);
    }

    #[tokio::test]
    async fn db_ops_carry_the_database_name() {
        let (mut client, server) = pair(vec![Response::ok(1), Response::ok(2)]);
        client.db_create("shop").await.unwrap();
        client.db_drop("shop").await.unwrap();
        let seen = server.await.unwrap();
        assert_eq!(seen[0].op, OP_DB_CREATE);
        assert_eq!(seen[0].db.as_deref(), Some("shop"));
        assert_eq!(seen[0].id, 1);
        assert_eq!(seen[1].op, OP_DB_DROP);
        assert_eq!(seen[1].id, 2, "ids increment per connection");
    }

    #[tokio::test]
    async fn backup_ops_carry_db_and_backup_id() {
        let (mut client, server) = pair(vec![
            Response::ok(1),
            Response::ok(2),
            Response::ok(3),
            Response::ok(4),
        ]);
        client.db_backup("shop").await.unwrap();
        client.db_backups(Some("shop")).await.unwrap();
        client.db_backup_delete("shop", "b1").await.unwrap();
        client.db_restore("shop", "b1").await.unwrap();
        let seen = server.await.unwrap();
        assert_eq!(seen[0].op, OP_DB_BACKUP);
        assert_eq!(seen[0].db.as_deref(), Some("shop"));
        assert_eq!(seen[1].op, OP_DB_BACKUPS);
        // The id is only sent to the ops that name one snapshot.
        assert!(seen[1].backup.is_none());
        assert_eq!(seen[2].op, OP_DB_BACKUP_DELETE);
        assert_eq!(seen[2].backup.as_deref(), Some("b1"));
        assert_eq!(seen[3].op, OP_DB_RESTORE);
        assert_eq!(seen[3].backup.as_deref(), Some("b1"));
    }

    #[tokio::test]
    async fn listing_every_backup_omits_the_db() {
        let (mut client, server) = pair(vec![Response::ok(1)]);
        client.db_backups(None).await.unwrap();
        let seen = server.await.unwrap();
        assert_eq!(seen[0].op, OP_DB_BACKUPS);
        assert!(seen[0].db.is_none());
    }

    #[tokio::test]
    async fn the_password_never_crosses_the_wire() {
        let mut ok = Response::ok(1);
        ok.role = Some("Admin".into());
        let (mut client, server) = pair_for("a-long-secret", vec![ok]);
        client.login("alice", "a-long-secret").await.unwrap();

        let seen = server.await.unwrap();
        assert_eq!(seen.len(), 2, "a challenge and a proof");
        assert!(seen[0].client_nonce.is_some() && seen[0].client_proof.is_none());
        assert!(seen[1].client_proof.is_some() && seen[1].server_nonce.is_some());
        for req in &seen {
            let frame = encode_request(req).unwrap();
            assert!(!frame.contains("a-long-secret"), "{frame}");
            assert!(!frame.contains("password"), "{frame}");
        }
    }

    #[tokio::test]
    async fn a_server_that_cannot_prove_itself_is_refused() {
        // A peer that has the salt but not the stored verifier can say `ok`:
        // the client must not believe the role it hands out.
        let (client_side, server_side) = tokio::io::duplex(4096);
        tokio::spawn(async move {
            let (mut rd, mut wr) = tokio::io::split(server_side);
            let mut lines = BufReader::new(&mut rd);
            let mut account = FakeAccount::new("pw");
            loop {
                let mut line = String::new();
                if lines.read_line(&mut line).await.unwrap_or(0) == 0 {
                    break;
                }
                let req = decode_request(line.trim_end()).unwrap();
                let mut reply = account
                    .answer(&req, Response::ok(req.id))
                    .expect("a login step");
                reply.role = Some("Admin".into());
                reply.server_proof = None;
                if wr
                    .write_all(encode_response(&reply).unwrap().as_bytes())
                    .await
                    .is_err()
                {
                    break;
                }
            }
        });
        let mut client = Client::new(client_side);
        let err = client.login("alice", "pw").await.unwrap_err();
        assert!(err.to_string().contains("did not prove"), "{err}");
        assert!(err.is_credentials_error());
    }

    #[tokio::test]
    async fn passwd_proves_the_caller_and_sends_only_a_verifier() {
        let mut ok = Response::ok(1);
        ok.role = Some("Admin".into());
        let (mut client, server) = pair(vec![ok, Response::ok(2)]);
        client.login("alice", "pw").await.unwrap();
        client
            .passwd(None, Some("pw"), "a-new-password")
            .await
            .unwrap();

        let seen = server.await.unwrap();
        assert_eq!(seen.len(), 4, "two login frames, then the passwd exchange");
        assert_eq!(seen[2].op, OP_PASSWD);
        assert!(seen[2].client_nonce.is_some() && seen[2].new_verifier.is_none());
        assert!(seen[3].client_proof.is_some());
        let verifier = seen[3].new_verifier.as_deref().expect("a verifier");
        assert!(
            scram::Verifier::parse(verifier)
                .unwrap()
                .matches("a-new-password")
        );
        for req in &seen {
            let frame = encode_request(req).unwrap();
            assert!(!frame.contains("a-new-password"), "{frame}");
            assert!(!frame.contains("\"pw\""), "{frame}");
        }
    }

    #[tokio::test]
    async fn passwd_refuses_a_short_new_password_before_sending_it() {
        let (mut client, seen) = pair(vec![]);
        let err = client
            .passwd(None, None, "short")
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("at least 8"), "{err}");
        drop(client);
        assert!(seen.await.unwrap().is_empty(), "nothing was sent");
    }

    #[tokio::test]
    async fn a_challenge_asking_for_terabytes_is_refused_before_deriving() {
        let (client_side, server_side) = tokio::io::duplex(4096);
        tokio::spawn(async move {
            let (mut rd, mut wr) = tokio::io::split(server_side);
            let mut lines = BufReader::new(&mut rd);
            let mut line = String::new();
            if lines.read_line(&mut line).await.unwrap_or(0) == 0 {
                return;
            }
            let req = decode_request(line.trim_end()).unwrap();
            let mut ok = Response::ok(req.id);
            ok.auth = Some(tinydb_proto_lib::AuthChallenge {
                scheme: scram::SCHEME.to_string(),
                salt: scram::b64(&[7u8; 16]),
                m_kib: 2_000_000,
                t: 3,
                p: 1,
                server_nonce: scram::b64(&scram::random_nonce()),
            });
            let _ = wr.write_all(encode_response(&ok).unwrap().as_bytes()).await;
        });
        let mut client = Client::new(client_side);
        let err = client.login("alice", "pw").await.unwrap_err();
        assert!(err.to_string().contains("argon2id cost"), "{err}");
    }

    #[tokio::test]
    async fn a_challenge_with_a_wrong_sized_salt_is_refused() {
        // An 8-byte salt was the old floor and a huge field is the old
        // unbounded decode: both are refused before anything is derived.
        for salt in [vec![7u8; 8], vec![7u8; 512]] {
            let (client_side, server_side) = tokio::io::duplex(4096);
            tokio::spawn(async move {
                let (mut rd, mut wr) = tokio::io::split(server_side);
                let mut lines = BufReader::new(&mut rd);
                let mut line = String::new();
                if lines.read_line(&mut line).await.unwrap_or(0) == 0 {
                    return;
                }
                let req = decode_request(line.trim_end()).unwrap();
                let mut ok = Response::ok(req.id);
                ok.auth = Some(tinydb_proto_lib::AuthChallenge {
                    scheme: scram::SCHEME.to_string(),
                    salt: scram::b64(&salt),
                    m_kib: 65536,
                    t: 3,
                    p: 1,
                    server_nonce: scram::b64(&scram::random_nonce()),
                });
                let _ = wr.write_all(encode_response(&ok).unwrap().as_bytes()).await;
            });
            let mut client = Client::new(client_side);
            let err = client.login("alice", "pw").await.unwrap_err().to_string();
            assert!(err.contains("challenge salt"), "{err}");
        }
    }

    #[tokio::test]
    async fn a_challenge_of_another_scheme_is_refused() {
        let (client_side, server_side) = tokio::io::duplex(4096);
        tokio::spawn(async move {
            let (mut rd, mut wr) = tokio::io::split(server_side);
            let mut lines = BufReader::new(&mut rd);
            let mut line = String::new();
            if lines.read_line(&mut line).await.unwrap_or(0) == 0 {
                return;
            }
            let req = decode_request(line.trim_end()).unwrap();
            let mut ok = Response::ok(req.id);
            ok.auth = Some(tinydb_proto_lib::AuthChallenge {
                scheme: "plaintext-v0".to_string(),
                salt: scram::b64(&[7u8; 16]),
                m_kib: 65536,
                t: 3,
                p: 1,
                server_nonce: scram::b64(&scram::random_nonce()),
            });
            let _ = wr.write_all(encode_response(&ok).unwrap().as_bytes()).await;
        });
        let mut client = Client::new(client_side);
        let err = client.login("alice", "pw").await.unwrap_err();
        assert!(err.to_string().contains("unsupported auth scheme"), "{err}");
    }
}
