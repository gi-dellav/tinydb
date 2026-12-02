use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Client -> server. One JSON object per line.
///
/// Backward compatible: `params`/`sqls` are optional; old clients that send
/// only `{id, op, db, sql}` keep working unchanged.
#[derive(Debug, Deserialize)]
pub struct Request {
    pub id: u64,
    pub op: String,
    pub username: Option<String>,
    pub password: Option<String>,
    pub db: Option<String>,
    pub sql: Option<String>,
    /// Bound to `?1, ?2, ...` placeholders (read/write). Avoids string
    /// interpolation, enables server-side statement reuse, shrinks JSON.
    #[serde(default)]
    pub params: Option<Vec<Value>>,
    /// Statements for `write_batch` (each single-statement, `;`-free).
    /// If `params` is also set, its values bind to *every* statement.
    #[serde(default)]
    pub sqls: Option<Vec<String>>,
}

/// Server -> client. Always carries the request `id`.
#[derive(Debug, Serialize)]
pub struct Response {
    pub id: u64,
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub columns: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rows: Option<Vec<Vec<Value>>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub row_count: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rows_affected: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_insert_rowid: Option<i64>,
    /// `stats` op payload (counters + averages).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stats: Option<Value>,
    /// `write_batch` payload: total statements applied in the txn.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub statements: Option<usize>,
    /// `db_list` payload: every logical database name, sorted.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub databases: Option<Vec<String>>,
}

impl Response {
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
            id,
            ok: false,
            error: Some(msg.into()),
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
}
