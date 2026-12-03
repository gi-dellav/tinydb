//! Wire types for the tinydb protocol: one JSON object per line, in both
//! directions.
//!
//! Deliberately dependency-light (`serde` + `serde_json`, no runtime, no
//! sockets): the server and every client depend on this crate, so a change to
//! the message shape breaks all of them at compile time instead of silently
//! at run time.

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Op names understood by the server. Both sides match on these.
pub const OP_LOGIN: &str = "login";
pub const OP_READ: &str = "read";
pub const OP_WRITE: &str = "write";
pub const OP_WRITE_BATCH: &str = "write_batch";
pub const OP_STATS: &str = "stats";
pub const OP_DB_LIST: &str = "db_list";
pub const OP_DB_CREATE: &str = "db_create";
pub const OP_DB_DROP: &str = "db_drop";

/// Client -> server. One JSON object per line.
///
/// Backward compatible: `params`/`sqls` are optional; old clients that send
/// only `{id, op, db, sql}` keep working unchanged.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Request {
    /// Correlation id, assigned by the client when the request is sent.
    pub id: u64,
    pub op: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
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
}

impl Request {
    /// A request with no payload fields set; the client overwrites `id`.
    pub fn new(op: &str) -> Self {
        Self {
            id: 0,
            op: op.to_string(),
            username: None,
            password: None,
            db: None,
            sql: None,
            params: None,
            sqls: None,
        }
    }
}

/// Server -> client. Always carries the request `id`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Response {
    pub id: u64,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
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
}

impl Response {
    /// Empty successful response. Fields are filled in by the op handler.
    pub fn ok(id: u64) -> Self {
        Self {
            id,
            ok: true,
            error: None,
            role: None,
            columns: None,
            rows: None,
            row_count: None,
            rows_affected: None,
            last_insert_rowid: None,
            stats: None,
            statements: None,
            databases: None,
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
