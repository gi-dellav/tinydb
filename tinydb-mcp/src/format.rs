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

    pub fn error(message: impl Into<String>) -> CallToolResult {
        CallToolResult::error(vec![ContentBlock::text(message.into())])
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
}
