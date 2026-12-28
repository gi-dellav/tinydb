//! Wire response -> tool result.
//!
//! Every tool answers with both a compact text table (what a chat client shows)
//! and `structuredContent` (what an agent can parse), so neither consumer has
//! to parse the other's format.

use rmcp::model::{CallToolResult, ContentBlock};
use serde_json::{Value, json};
use tinydb_proto_lib::{BackupInfo, Response};

/// Longest cell rendered in the text table before truncation.
const CELL: usize = 60;

pub struct Output {
    pub text: String,
    pub data: Value,
}

impl Output {
    pub fn into_result(self) -> CallToolResult {
        let mut result = CallToolResult::success(vec![ContentBlock::text(self.text)]);
        result.structured_content = Some(self.data);
        result
    }

    /// A failed call: the message for a chat client, the same message plus its
    /// [`ErrorKind`] in `structuredContent` for an agent that branches instead
    /// of string-matching.
    pub fn error(e: impl Into<ToolError>) -> CallToolResult {
        let e = e.into();
        let mut result = CallToolResult::error(vec![ContentBlock::text(e.message.clone())]);
        result.structured_content = Some(json!({
            "error": { "kind": e.kind.as_str(), "message": e.message }
        }));
        result
    }
}

/// Why a call failed. The message is the gate's or tinydb's own wording,
/// passed through verbatim; the kind is what a structured agent needs to know
/// whether retrying, fixing the SQL or asking the operator is the way out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorKind {
    /// A local safety gate refused: `--read-only`, `--allow-admin`,
    /// `--no-backup` or `--no-destructive`. Only the operator can change it.
    Gated,
    /// A destructive call arrived without `confirm: true`.
    Confirm,
    /// This request carried no usable credentials, or tinydb rejected them.
    Credentials,
    /// tinydb answered with an error of its own: a SQL error, `forbidden`, an
    /// unknown database. The connection is healthy.
    Server,
    /// The connection failed, timed out or spoke something untrustworthy. The
    /// next call reconnects; the failed one was not retried.
    Transport,
    /// What was asked for does not exist (an unknown table, a snapshot the
    /// server did not produce).
    NotFound,
}

impl ErrorKind {
    pub fn as_str(self) -> &'static str {
        match self {
            ErrorKind::Gated => "gated",
            ErrorKind::Confirm => "confirm",
            ErrorKind::Credentials => "credentials",
            ErrorKind::Server => "server",
            ErrorKind::Transport => "transport",
            ErrorKind::NotFound => "not_found",
        }
    }
}

/// A tool-level failure: the message for humans, the kind for agents.
#[derive(Debug, Clone)]
pub struct ToolError {
    pub kind: ErrorKind,
    pub message: String,
}

impl ToolError {
    pub fn new(kind: ErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }

    /// A local gate refused; the operator has to change the flag.
    pub fn gated(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::Gated, message)
    }

    /// A destructive call without `confirm: true`.
    pub fn confirm(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::Confirm, message)
    }

    pub fn credentials(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::Credentials, message)
    }

    pub fn not_found(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::NotFound, message)
    }
}

/// A readable table plus the same rows as JSON objects.
pub fn read_output(resp: &Response, max_rows: usize) -> Output {
    let columns = resp.columns.clone().unwrap_or_default();
    let rows = resp.rows.clone().unwrap_or_default();
    let total = resp.row_count.unwrap_or(rows.len());
    let shown = rows.len().min(max_rows);
    let truncated = rows.len() > shown;

    let mut text = String::new();
    if columns.is_empty() {
        text.push_str("(no columns)");
    } else {
        text.push_str(&table(&columns, &rows[..shown]));
    }
    if truncated {
        text.push_str(&format!(
            "\n(showing {shown} of {} rows; narrow the query with LIMIT/OFFSET to see the rest)",
            rows.len()
        ));
    }
    text.push_str(&format!("\n({} row{})", total, plural(total)));

    Output {
        text,
        data: json!({
            "columns": columns,
            "rows": object_rows(&columns, &rows[..shown]),
            "row_count": total,
            "truncated": truncated,
        }),
    }
}

/// Write/batch metadata. `statements` is only present for a batch.
pub fn write_output(resp: &Response) -> Output {
    let rows_affected = resp.rows_affected.unwrap_or(0);
    let last_insert_rowid = resp.last_insert_rowid.unwrap_or(0);
    let mut text =
        format!("OK (rows_affected={rows_affected}, last_insert_rowid={last_insert_rowid})");
    let mut data = json!({
        "rows_affected": rows_affected,
        "last_insert_rowid": last_insert_rowid,
    });
    if let Some(statements) = resp.statements {
        text.push_str(&format!(", statements={statements}"));
        data["statements"] = json!(statements);
    }
    Output { text, data }
}

/// One snapshot as a table-ready line: db, id, size and age.
pub fn backup_line(info: &BackupInfo) -> String {
    format!(
        "{}  {}  {} bytes  created_ms={}",
        info.db, info.id, info.bytes, info.created_ms
    )
}

/// The `list_backups` answer: one line per snapshot plus the same data as JSON.
pub fn backups_output(backups: &[BackupInfo]) -> Output {
    let mut text = if backups.is_empty() {
        "(no backups)".to_string()
    } else {
        backups
            .iter()
            .map(backup_line)
            .collect::<Vec<_>>()
            .join("\n")
    };
    text.push_str(&format!(
        "\n({} backup{})",
        backups.len(),
        plural(backups.len())
    ));
    Output {
        text,
        data: json!({ "backups": backups }),
    }
}

/// Rows as an array of objects, so an agent can address columns by name.
pub fn object_rows(columns: &[String], rows: &[Vec<Value>]) -> Vec<Value> {
    rows.iter()
        .map(|row| {
            let mut object = serde_json::Map::new();
            for (i, name) in columns.iter().enumerate() {
                object.insert(name.clone(), row.get(i).cloned().unwrap_or(Value::Null));
            }
            Value::Object(object)
        })
        .collect()
}

fn table(columns: &[String], rows: &[Vec<Value>]) -> String {
    let mut widths: Vec<usize> = columns.iter().map(|c| c.chars().count()).collect();
    let cells: Vec<Vec<String>> = rows
        .iter()
        .map(|row| {
            columns
                .iter()
                .enumerate()
                .map(|(i, _)| cell_text(row.get(i).unwrap_or(&Value::Null)))
                .collect()
        })
        .collect();
    for row in &cells {
        for (i, cell) in row.iter().enumerate() {
            widths[i] = widths[i].max(cell.chars().count());
        }
    }

    let mut out = String::new();
    out.push_str(&format_row(columns, &widths));
    let dashes: Vec<String> = widths.iter().map(|w| "-".repeat(*w)).collect();
    out.push('\n');
    out.push_str(&format_row(&dashes, &widths));
    for row in &cells {
        out.push('\n');
        out.push_str(&format_row(row, &widths));
    }
    out
}

fn format_row(cells: &[String], widths: &[usize]) -> String {
    cells
        .iter()
        .enumerate()
        .map(|(i, cell)| format!("{cell:<width$}", width = widths[i]))
        .collect::<Vec<_>>()
        .join("  ")
        .trim_end()
        .to_string()
}

fn cell_text(value: &Value) -> String {
    let text = match value {
        Value::Null => "NULL".to_string(),
        Value::String(s) => s.clone(),
        other => other.to_string(),
    };
    let text = text.replace('\n', "\\n").replace('\r', "\\r");
    // Whatever else a terminal would act on (ESC above all) must not reach the
    // screen, and the column padding assumes one printable cell.
    let text: String = text
        .chars()
        .map(|c| match c {
            '\t' => ' ',
            c if c.is_control() => '?',
            c => c,
        })
        .collect();
    if text.chars().count() > CELL {
        let head: String = text.chars().take(CELL).collect();
        format!("{head}...")
    } else {
        text
    }
}

fn plural(n: usize) -> &'static str {
    if n == 1 { "" } else { "s" }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn resp(columns: &[&str], rows: Vec<Vec<Value>>) -> Response {
        let mut r = Response::ok(1);
        r.columns = Some(columns.iter().map(|c| c.to_string()).collect());
        r.row_count = Some(rows.len());
        r.rows = Some(rows);
        r
    }

    #[test]
    fn rows_become_named_objects() {
        let out = read_output(&resp(&["id", "name"], vec![vec![json!(1), json!("a")]]), 10);
        assert_eq!(out.data["rows"][0]["id"], json!(1));
        assert_eq!(out.data["rows"][0]["name"], json!("a"));
        assert_eq!(out.data["row_count"], json!(1));
        assert_eq!(out.data["truncated"], json!(false));
        assert!(out.text.contains("id  name"), "{}", out.text);
        assert!(out.text.ends_with("(1 row)"), "{}", out.text);
    }

    #[test]
    fn empty_result_is_explicit() {
        let out = read_output(&resp(&["id"], vec![]), 10);
        assert_eq!(out.data["rows"], json!([]));
        assert!(out.text.ends_with("(0 rows)"), "{}", out.text);
    }

    #[test]
    fn rows_past_the_cap_are_dropped_and_flagged() {
        let rows = (0..5).map(|i| vec![json!(i)]).collect();
        let out = read_output(&resp(&["i"], rows), 2);
        assert_eq!(out.data["rows"].as_array().unwrap().len(), 2);
        assert_eq!(out.data["truncated"], json!(true));
        assert_eq!(out.data["row_count"], json!(5));
        assert!(out.text.contains("showing 2 of 5 rows"), "{}", out.text);
        // The advice has to be something the caller can actually do.
        assert!(out.text.contains("LIMIT/OFFSET"), "{}", out.text);
        assert!(!out.text.contains("--max-rows"), "{}", out.text);
    }

    #[test]
    fn null_unicode_and_nested_values_render() {
        let out = read_output(
            &resp(
                &["a", "b", "c"],
                vec![vec![Value::Null, json!("héllo"), json!({"k": [1, 2]})]],
            ),
            10,
        );
        assert!(out.text.contains("NULL"), "{}", out.text);
        assert!(out.text.contains("héllo"), "{}", out.text);
        assert_eq!(out.data["rows"][0]["a"], Value::Null);
        assert_eq!(out.data["rows"][0]["c"]["k"][1], json!(2));
    }

    #[test]
    fn long_cells_are_truncated_but_kept_whole_in_json() {
        let long = "x".repeat(200);
        let out = read_output(&resp(&["v"], vec![vec![json!(long)]]), 10);
        assert!(out.text.contains("..."), "{}", out.text);
        assert!(out.text.len() < 200, "table stayed bounded");
        assert_eq!(out.data["rows"][0]["v"], json!(long));
    }

    #[test]
    fn newlines_in_cells_do_not_break_the_table() {
        let out = read_output(&resp(&["v"], vec![vec![json!("a\nb")]]), 10);
        assert_eq!(out.text.lines().count(), 4, "{}", out.text);
        assert!(out.text.contains("a\\nb"), "{}", out.text);
    }

    #[test]
    fn control_characters_in_cells_are_neutralised() {
        // A cell is server data shown on someone's terminal: an ESC in it must
        // not repaint the table, and a tab must not break the padding.
        let out = read_output(&resp(&["v"], vec![vec![json!("a\u{1b}[2Jb\tc")]]), 10);
        assert!(
            !out.text.contains('\u{1b}'),
            "escape reached the output: {:?}",
            out.text
        );
        assert!(out.text.contains("a?[2Jb c"), "{}", out.text);
        // The structured copy keeps the value it was given, untouched.
        assert_eq!(out.data["rows"][0]["v"], json!("a\u{1b}[2Jb\tc"));
    }

    #[test]
    fn write_output_reports_metadata() {
        let mut r = Response::ok(1);
        r.rows_affected = Some(3);
        r.last_insert_rowid = Some(9);
        r.statements = Some(2);
        let out = write_output(&r);
        assert!(out.text.contains("rows_affected=3"), "{}", out.text);
        assert!(out.text.contains("statements=2"), "{}", out.text);
        assert_eq!(out.data["last_insert_rowid"], json!(9));
        assert_eq!(out.data["statements"], json!(2));
    }

    #[test]
    fn write_output_without_a_batch_has_no_statements_key() {
        let mut r = Response::ok(1);
        r.rows_affected = Some(1);
        let out = write_output(&r);
        assert!(out.data.get("statements").is_none());
    }

    #[test]
    fn structured_content_is_set_on_success_results() {
        let out = read_output(&resp(&["id"], vec![vec![json!(1)]]), 10);
        let result = out.into_result();
        assert_eq!(result.is_error, Some(false));
        assert_eq!(result.structured_content.unwrap()["row_count"], json!(1));
    }

    #[test]
    fn an_error_result_carries_its_kind_and_the_message_verbatim() {
        let message = "refused: this server was started with --read-only";
        let result = Output::error(ToolError::gated(message));
        assert_eq!(result.is_error, Some(true));
        let text = result.content[0].as_text().unwrap().text.clone();
        assert_eq!(text, message);
        let structured = result.structured_content.unwrap();
        assert_eq!(structured["error"]["kind"], json!("gated"));
        assert_eq!(structured["error"]["message"], json!(message));
    }

    #[test]
    fn every_kind_has_a_stable_wire_name() {
        assert_eq!(ErrorKind::Gated.as_str(), "gated");
        assert_eq!(ErrorKind::Confirm.as_str(), "confirm");
        assert_eq!(ErrorKind::Credentials.as_str(), "credentials");
        assert_eq!(ErrorKind::Server.as_str(), "server");
        assert_eq!(ErrorKind::Transport.as_str(), "transport");
        assert_eq!(ErrorKind::NotFound.as_str(), "not_found");
    }
}
