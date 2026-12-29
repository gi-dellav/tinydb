//! Wire types for the tinydb protocol: one JSON object per line, in both
//! directions.
//!
//! No runtime, no sockets: the server and every client depend on this crate,
//! so a change to the message shape breaks all of them at compile time
//! instead of silently at run time. The one piece of logic here is
//! [`scram`], the login proof, because both sides must run the same code.
//!
//! There is deliberately no field a plaintext password could travel in.

#![forbid(unsafe_code)]

pub mod scram;
pub mod testing;

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Op names understood by the server. Both sides match on these.
pub const OP_LOGIN: &str = "login";
pub const OP_PASSWD: &str = "passwd";
pub const OP_USER_ADD: &str = "user_add";
pub const OP_READ: &str = "read";
pub const OP_WRITE: &str = "write";
pub const OP_WRITE_BATCH: &str = "write_batch";
pub const OP_STATS: &str = "stats";
pub const OP_DB_LIST: &str = "db_list";
pub const OP_DB_CREATE: &str = "db_create";
pub const OP_DB_DROP: &str = "db_drop";
pub const OP_DB_BACKUP: &str = "db_backup";
pub const OP_DB_BACKUPS: &str = "db_backups";
pub const OP_DB_BACKUP_DELETE: &str = "db_backup_delete";
pub const OP_DB_RESTORE: &str = "db_restore";

/// Shortest password any path accepts, so the clients, the CLI and the
/// bootstrap flags enforce one rule instead of each keeping its own copy.
///
/// The server cannot check it: a password reaches it only as a derived
/// verifier, which carries no length. The floor is therefore worth exactly as
/// much as the clients that enforce it.
pub const MIN_PASSWORD_LEN: usize = 8;

/// One server-side snapshot. `id` is opaque to clients; `created_ms` is unix
/// milliseconds so every client can render ages without a date library.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupInfo {
    pub id: String,
    pub db: String,
    pub bytes: u64,
    pub created_ms: u64,
}

/// Client -> server. One JSON object per line.
///
/// Backward compatible: `params`/`sqls` are optional; old clients that send
/// only `{id, op, db, sql}` keep working unchanged.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    /// Correlation id, assigned by the client when the request is sent.
    pub id: u64,
    pub op: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// `login` / `passwd` step 1: a fresh client nonce (base64url, 32 bytes).
    /// Starting an exchange is what asks the server for a challenge.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_nonce: Option<String>,
    /// `login` / `passwd` step 2: the proof built from the password and the
    /// nonces (`scram::Proof::client_proof`, base64url). The password itself
    /// never goes on the wire.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_proof: Option<String>,
    /// step 2: echoes the server nonce from the challenge, so a proof cannot
    /// be replayed against another exchange.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_nonce: Option<String>,
    /// `passwd` / `user_add` payload: the new password's verifier
    /// (`scram::Verifier::encode`). Derived by the client, which is the only
    /// side that ever held the plaintext.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_verifier: Option<String>,
    /// `user_add` payload: the role of the account being created.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub db: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sql: Option<String>,
    /// Bound to `?1, ?2, ...` placeholders (read/write). Avoids string
    /// interpolation, enables server-side statement reuse, shrinks JSON.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub params: Option<Vec<Value>>,
    /// Statements for `write_batch` (each single-statement, `;`-free).
    /// If `params` is also set, its values bind to *every* statement.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sqls: Option<Vec<String>>,
    /// Backup id for `db_backup_delete` / `db_restore` (never "latest":
    /// restoring the wrong snapshot is destructive, so the client names one).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup: Option<String>,
}

impl Request {
    /// A request with no payload fields set; the client overwrites `id`.
    pub fn new(op: &str) -> Self {
        Self {
            id: 0,
            op: op.to_string(),
            username: None,
            client_nonce: None,
            client_proof: None,
            server_nonce: None,
            new_verifier: None,
            role: None,
            db: None,
            sql: None,
            params: None,
            sqls: None,
            backup: None,
        }
    }
}

/// Step 1's answer: everything the client needs to build its proof. Answered
/// the same way for an account that does not exist, with a stand-in salt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthChallenge {
    /// [`scram::SCHEME`].
    pub scheme: String,
    /// Base64url salt of the stored verifier.
    pub salt: String,
    /// Argon2id parameters to derive with (`scram::KdfParams`).
    pub m_kib: u32,
    pub t: u32,
    pub p: u32,
    /// Fresh per exchange, base64url. Bound into the proof.
    pub server_nonce: String,
}

/// Server -> client. Always carries the request `id`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Response {
    pub id: u64,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    /// `login` / `passwd` step 1: the challenge to answer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth: Option<AuthChallenge>,
    /// step 2: `HMAC(ServerKey, transcript)`, base64url. Proves the peer holds
    /// the account's verifier, so a client can refuse a fake server.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_proof: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub columns: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rows: Option<Vec<Vec<Value>>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub row_count: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rows_affected: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_insert_rowid: Option<i64>,
    /// `stats` op payload (counters + averages).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stats: Option<Value>,
    /// `write_batch` payload: total statements applied in the txn.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub statements: Option<usize>,
    /// `db_list` payload: every logical database name, sorted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub databases: Option<Vec<String>>,
    /// `db_backup` / `db_restore` payload: the snapshot just taken. Boxed so
    /// this struct stays cheap to pass around (every op returns one).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup: Option<Box<BackupInfo>>,
    /// `db_backups` payload: snapshots, newest first.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backups: Option<Vec<BackupInfo>>,
}

impl Response {
    /// Empty successful response. Fields are filled in by the op handler.
    pub fn ok(id: u64) -> Self {
        Self {
            id,
            ok: true,
            error: None,
            role: None,
            auth: None,
            server_proof: None,
            columns: None,
            rows: None,
            row_count: None,
            rows_affected: None,
            last_insert_rowid: None,
            stats: None,
            statements: None,
            databases: None,
            backup: None,
            backups: None,
        }
    }

    pub fn err(id: u64, msg: impl Into<String>) -> Self {
        Self {
            ok: false,
            error: Some(msg.into()),
            ..Self::ok(id)
        }
    }
}

/// Serialize a request as one line (the trailing `\n` is the frame).
///
/// JSON strings escape newlines, so the result never spans two lines.
pub fn encode_request(req: &Request) -> Result<String, serde_json::Error> {
    let mut line = serde_json::to_string(req)?;
    line.push('\n');
    Ok(line)
}

/// Serialize a response as one line (the trailing `\n` is the frame).
pub fn encode_response(resp: &Response) -> Result<String, serde_json::Error> {
    let mut line = serde_json::to_string(resp)?;
    line.push('\n');
    Ok(line)
}

pub fn decode_request(line: &str) -> Result<Request, serde_json::Error> {
    serde_json::from_str(line)
}

pub fn decode_response(line: &str) -> Result<Response, serde_json::Error> {
    serde_json::from_str(line)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn request_roundtrips_with_params() {
        let mut req = Request::new(OP_WRITE);
        req.id = 3;
        req.db = Some("shop".into());
        req.sql = Some("INSERT INTO t VALUES(?1)".into());
        req.params = Some(vec![json!("a"), json!(1)]);
        let line = encode_request(&req).unwrap();
        let back = decode_request(line.trim_end()).unwrap();
        assert_eq!(back.id, 3);
        assert_eq!(back.op, OP_WRITE);
        assert_eq!(back.params.unwrap().len(), 2);
    }

    #[test]
    fn encoded_frame_is_a_single_line() {
        // Newlines inside values must be escaped, not split the frame.
        let mut req = Request::new(OP_READ);
        req.sql = Some("SELECT\n1\n-- multi\r\nline".into());
        let line = encode_request(&req).unwrap();
        assert!(line.ends_with('\n'));
        assert_eq!(line.matches('\n').count(), 1);
    }

    #[test]
    fn absent_optional_fields_are_omitted_and_tolerated() {
        let line = encode_request(&Request::new(OP_STATS)).unwrap();
        assert_eq!(line, "{\"id\":0,\"op\":\"stats\"}\n");
        // A response missing every optional field is still valid.
        let resp = decode_response("{\"id\":1,\"ok\":true}").unwrap();
        assert!(resp.ok);
        assert!(resp.rows.is_none());
    }

    #[test]
    fn backup_fields_roundtrip_and_stay_optional() {
        let mut req = Request::new(OP_DB_RESTORE);
        req.db = Some("shop".into());
        req.backup = Some("1700000000-0".into());
        let line = encode_request(&req).unwrap();
        assert_eq!(
            decode_request(line.trim_end()).unwrap().backup.as_deref(),
            Some("1700000000-0")
        );

        // A frame from a client that knows nothing about backups still decodes.
        let old = decode_request(r#"{"id":1,"op":"read","db":"shop"}"#).unwrap();
        assert!(old.backup.is_none());

        let mut resp = Response::ok(1);
        assert_eq!(
            encode_response(&resp).unwrap(),
            "{\"id\":1,\"ok\":true}\n",
            "backup fields are omitted when absent"
        );
        resp.backup = Some(Box::new(BackupInfo {
            id: "b1".into(),
            db: "shop".into(),
            bytes: 4096,
            created_ms: 1,
        }));
        let back = decode_response(encode_response(&resp).unwrap().trim_end()).unwrap();
        assert_eq!(back.backup.unwrap().bytes, 4096);
    }

    #[test]
    fn a_login_exchange_roundtrips_without_a_password_field() {
        let mut ask = Request::new(OP_LOGIN);
        ask.id = 1;
        ask.username = Some("alice".into());
        ask.client_nonce = Some("bm9uY2U".into());
        let line = encode_request(&ask).unwrap();
        assert!(line.contains("client_nonce"), "{line}");
        assert!(
            !line.contains("password"),
            "no field could carry one: {line}"
        );

        let mut challenge = Response::ok(1);
        challenge.auth = Some(AuthChallenge {
            scheme: scram::SCHEME.into(),
            salt: "c2FsdA".into(),
            m_kib: 65536,
            t: 3,
            p: 1,
            server_nonce: "c25vbmNl".into(),
        });
        let back = decode_response(encode_response(&challenge).unwrap().trim_end()).unwrap();
        assert_eq!(back.auth, challenge.auth);
        // A reply that knows nothing about the exchange still decodes.
        assert!(
            decode_response(r#"{"id":1,"ok":true,"role":"Admin"}"#)
                .unwrap()
                .auth
                .is_none()
        );

        let mut proof = Request::new(OP_LOGIN);
        proof.id = 2;
        proof.client_proof = Some("cHJvb2Y".into());
        proof.server_nonce = Some("c25vbmNl".into());
        let mut answer = Response::ok(2);
        answer.server_proof = Some("c2ln".into());
        assert_eq!(
            decode_request(encode_request(&proof).unwrap().trim_end())
                .unwrap()
                .client_proof
                .as_deref(),
            Some("cHJvb2Y")
        );
        assert_eq!(
            decode_response(encode_response(&answer).unwrap().trim_end())
                .unwrap()
                .server_proof
                .as_deref(),
            Some("c2ln")
        );
    }

    #[test]
    fn a_misspelled_field_is_refused_rather_than_dropped() {
        // A dropped `client_proof` would look like a silent step 1, not a bug.
        let err = decode_request(r#"{"id":1,"op":"login","client_prof":"x"}"#).unwrap_err();
        assert!(err.to_string().contains("client_prof"), "{err}");
        assert!(decode_response(r#"{"id":1,"ok":true,"server_proff":"x"}"#).is_err());
    }

    #[test]
    fn error_response_roundtrips() {
        let resp = Response::err(9, "not authenticated");
        assert!(!resp.ok);
        let line = encode_response(&resp).unwrap();
        let back = decode_response(line.trim_end()).unwrap();
        assert_eq!(back.id, 9);
        assert_eq!(back.error.as_deref(), Some("not authenticated"));
        assert!(back.role.is_none() && back.rows.is_none());
    }
}
