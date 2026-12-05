//! One connection, login once, newline-delimited JSON RPC.
//!
//! Generic over the stream: [`Client::connect`] wires TCP + TLS, while
//! [`Client::new`] accepts any `AsyncRead + AsyncWrite` (unix socket, in-memory
//! pipe in tests, a different TLS stack in another client).

use crate::error::ClientError;
use anyhow::Context;
use serde_json::Value;
use tinydb_proto_lib::{
    OP_DB_BACKUP, OP_DB_BACKUP_DELETE, OP_DB_BACKUPS, OP_DB_CREATE, OP_DB_DROP, OP_DB_LIST,
    OP_DB_RESTORE, OP_LOGIN, OP_STATS, OP_WRITE_BATCH, Request, Response, decode_response,
    encode_request,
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
}

impl<S: AsyncRead + AsyncWrite + Unpin> Client<S> {
    /// Wrap an already-connected stream.
    pub fn new(stream: S) -> Self {
        let (reader, writer) = tokio::io::split(stream);
        Self {
            reader: BufReader::new(reader).lines(),
            writer,
            next_id: 1,
        }
    }

    pub async fn login(&mut self, user: &str, password: &str) -> Result<String, ClientError> {
        let mut req = Request::new(OP_LOGIN);
        req.username = Some(user.to_string());
        req.password = Some(password.to_string());
        let resp = self.send(req).await?;
        resp.role.ok_or_else(|| ClientError::Auth {
            message: "login response missing role".to_string(),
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
    Ok(Client::new(tls))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use tinydb_proto_lib::{OP_READ, OP_WRITE, decode_request, encode_response};

    /// A client plus a tiny in-memory server that reads one request per reply
    /// and hands back the requests it saw.
    fn pair(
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
            for reply in replies {
                let mut line = String::new();
                if lines.read_line(&mut line).await.unwrap() == 0 {
                    break;
                }
                out.push(decode_request(line.trim_end()).unwrap());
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
}
