//! The MCP tool surface.
//!
//! Reads are always available. Writes are refused when the operator started
//! the server with `--read-only`, database lifecycle and backup tools are
//! refused unless `--allow-admin` was given, `--no-backup` drops the backup
//! tools entirely, and `--no-destructive` keeps them minus the two calls that
//! cannot be undone (`restore_database`, `delete_backup`). Those flags are
//! guardrails; the real boundary is the tinydb account's role, which the server
//! enforces itself and whose refusals are passed through verbatim.

use std::sync::Arc;
use std::time::Duration;

use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::CallToolResult;
use rmcp::schemars;
use rmcp::service::RequestContext;
use rmcp::{ErrorData, RoleServer, ServerHandler, tool, tool_handler, tool_router};
use serde::Deserialize;
use serde_json::Value;
use tinydb_proto_lib::{
    OP_DB_BACKUP, OP_DB_BACKUP_DELETE, OP_DB_BACKUPS, OP_DB_CREATE, OP_DB_DROP, OP_DB_LIST,
    OP_DB_RESTORE, OP_READ, OP_STATS, OP_WRITE, OP_WRITE_BATCH, Request, Response,
};

use tinydb_client_lib::error::ClientError;

use crate::config::Config;
use crate::format::{self, ErrorKind, Output, ToolError};
use crate::session::{Backend, Identity};

#[derive(Clone)]
pub struct TinyDb {
    config: Arc<Config>,
    backend: Arc<Backend>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct ReadQuery {
    /// Logical database name (e.g. shop, ~shared).
    pub db: String,
    /// One SQLite statement: SELECT, WITH or EXPLAIN. Values go in `params`.
    pub sql: String,
    /// Values bound to `?1`, `?2`, ... Never splice values into the SQL text.
    #[serde(default)]
    pub params: Vec<Value>,
    /// Rows to return; clamped to this server's --max-rows. The server still
    /// sends every row its own cap allows, so page with LIMIT/OFFSET when the
    /// table is larger than that.
    #[serde(default)]
    pub limit: Option<usize>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct WriteQuery {
    /// Logical database name.
    pub db: String,
    /// One SQLite statement (no trailing `;`-separated extras).
    pub sql: String,
    /// Values bound to `?1`, `?2`, ...
    #[serde(default)]
    pub params: Vec<Value>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct WriteBatch {
    /// Logical database name.
    pub db: String,
    /// Statements applied in one transaction: all succeed or none do.
    pub sqls: Vec<String>,
    /// Bound to every statement in the batch.
    #[serde(default)]
    pub params: Vec<Value>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct Tables {
    /// Logical database name.
    pub db: String,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct DescribeTable {
    /// Logical database name.
    pub db: String,
    /// Table or view name (bound as a parameter, never interpolated).
    pub table: String,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct Database {
    /// Logical database name (letters, digits, `-`, `_`).
    pub db: String,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct DropDatabase {
    /// Logical database name.
    pub db: String,
    /// Must be true: dropping a database deletes every row in it.
    pub confirm: bool,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct Backups {
    /// Logical database name, or omit it for every database's snapshots.
    #[serde(default)]
    pub db: Option<String>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct RestoreBackup {
    /// Logical database name.
    pub db: String,
    /// Snapshot id from `list_backups`; never guessed.
    pub backup: String,
    /// Must be true: the current contents of the database are replaced.
    pub confirm: bool,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct DeleteBackup {
    /// Logical database name.
    pub db: String,
    /// Snapshot id from `list_backups`.
    pub backup: String,
    /// Must be true: a deleted snapshot cannot be recovered.
    pub confirm: bool,
}

#[tool_router]
impl TinyDb {
    pub fn new(config: Arc<Config>, backend: Arc<Backend>) -> Self {
        Self { config, backend }
    }

    #[tool(
        description = "Report the tinydb connection, the account role, the active \
                       safety gates and the configured limits. Call this first.",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn server_status(
        &self,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, ErrorData> {
        let identity = match self.identity(&ctx) {
            Ok(id) => id,
            Err(message) => return Ok(Output::error(message)),
        };
        // Prove the connection works first, then report the role it settled on.
        let connection = match self
            .call(
                &identity,
                Request::new(OP_STATS),
                self.config.limits.read_timeout,
            )
            .await
        {
            Ok(_) => "ok".to_string(),
            Err(e) => e.message,
        };
        let role = self.backend.role(&identity);
        let mut lines = vec![
            format!("tinydb-mcp {} for tinydb", env!("CARGO_PKG_VERSION")),
            format!(
                "target: {}:{}",
                self.config.target.host, self.config.target.port
            ),
            format!("user: {}", identity.user),
            format!("role: {}", role.as_deref().unwrap_or("not connected yet")),
            format!("read-only: {}", self.config.gates.read_only),
            format!("admin tools: {}", self.config.gates.allow_admin),
            format!("backup tools: {}", !self.config.gates.no_backup),
            format!("destructive tools: {}", !self.config.gates.no_destructive),
            format!("max_rows: {}", self.config.limits.max_rows),
            format!("max_batch: {}", self.config.limits.max_batch),
            format!(
                "read timeout: {}ms",
                self.config.limits.read_timeout.as_millis()
            ),
            format!(
                "write timeout: {}ms",
                self.config.limits.write_timeout.as_millis()
            ),
            format!("max sessions: {}", self.config.target.max_sessions),
            format!(
                "sessions cached: {} (connections opened: {})",
                self.backend.session_count(),
                self.backend.connect_count()
            ),
        ];
        if self.config.gates.read_only {
            lines.push("write_query and write_batch will refuse.".to_string());
        }
        if !self.config.gates.allow_admin {
            lines.push(
                "database lifecycle and backup tools are disabled (start with \
                 --allow-admin to enable them)."
                    .to_string(),
            );
        }
        if self.config.gates.no_backup {
            lines.push("every backup tool will refuse (--no-backup).".to_string());
        }
        if self.config.gates.no_destructive {
            lines.push(
                "restore_database and delete_backup will refuse (--no-destructive); \
                 writes and backups still work."
                    .to_string(),
            );
        }
        lines.push(format!("connection: {connection}"));
        let text = lines.join("\n");
        let mut result = CallToolResult::success(vec![rmcp::model::ContentBlock::text(text)]);
        result.structured_content = Some(serde_json::json!({
            "target": format!("{}:{}", self.config.target.host, self.config.target.port),
            "user": identity.user,
            "role": role,
            "read_only": self.config.gates.read_only,
            "admin_tools": self.config.gates.allow_admin,
            "backup_tools": !self.config.gates.no_backup,
            "destructive_tools": !self.config.gates.no_destructive,
            "max_rows": self.config.limits.max_rows,
            "max_batch": self.config.limits.max_batch,
            "max_sessions": self.config.target.max_sessions,
            "sessions": self.backend.session_count(),
            "connections": self.backend.connect_count(),
        }));
        Ok(result)
    }

    #[tool(
        description = "Server-wide counters since tinydb started: reads, writes and \
                       batches (total, ok, errors, slow, average ms) plus read-pool \
                       hits/misses.",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn server_stats(
        &self,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, ErrorData> {
        let identity = match self.identity(&ctx) {
            Ok(id) => id,
            Err(message) => return Ok(Output::error(message)),
        };
        let resp = match self
            .call(
                &identity,
                Request::new(OP_STATS),
                self.config.limits.read_timeout,
            )
            .await
        {
            Ok(resp) => resp,
            Err(message) => return Ok(Output::error(message)),
        };
        let stats = resp.stats.unwrap_or(Value::Null);
        let text = serde_json::to_string_pretty(&stats).unwrap_or_else(|_| stats.to_string());
        let mut result = CallToolResult::success(vec![rmcp::model::ContentBlock::text(text)]);
        result.structured_content = Some(stats);
        Ok(result)
    }

    #[tool(
        description = "List the databases this account can open. Admin-only databases \
                       (names starting with '#') are hidden unless you are an Admin.",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn list_databases(
        &self,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, ErrorData> {
        let identity = match self.identity(&ctx) {
            Ok(id) => id,
            Err(message) => return Ok(Output::error(message)),
        };
        let resp = match self
            .call(
                &identity,
                Request::new(OP_DB_LIST),
                self.config.limits.read_timeout,
            )
            .await
        {
            Ok(resp) => resp,
            Err(message) => return Ok(Output::error(message)),
        };
        let names = resp.databases.unwrap_or_default();
        let text = if names.is_empty() {
            "(no databases)".to_string()
        } else {
            names.join("\n")
        };
        let mut result = CallToolResult::success(vec![rmcp::model::ContentBlock::text(text)]);
        result.structured_content = Some(serde_json::json!({ "databases": names }));
        Ok(result)
    }

    #[tool(
        description = "List the tables and views in a database.",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn list_tables(
        &self,
        Parameters(Tables { db }): Parameters<Tables>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, ErrorData> {
        let identity = match self.identity(&ctx) {
            Ok(id) => id,
            Err(message) => return Ok(Output::error(message)),
        };
        let sql = "SELECT name, type FROM sqlite_master \
                   WHERE type IN ('table', 'view') AND name NOT LIKE 'sqlite_%' \
                   ORDER BY type, name";
        let resp = match self.read(&identity, &db, sql, &[]).await {
            Ok(resp) => resp,
            Err(message) => return Ok(Output::error(message)),
        };
        Ok(format::read_output(&resp, self.config.limits.max_rows).into_result())
    }

    #[tool(
        description = "Describe a table: columns (type, nullability, default, primary \
                       key), indexes and foreign keys.",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn describe_table(
        &self,
        Parameters(DescribeTable { db, table }): Parameters<DescribeTable>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, ErrorData> {
        let identity = match self.identity(&ctx) {
            Ok(id) => id,
            Err(message) => return Ok(Output::error(message)),
        };
        let name = Value::String(table.clone());
        let mut data = serde_json::Map::new();
        let mut text = String::new();
        for (section, sql) in [
            ("columns", "SELECT * FROM pragma_table_info(?1)"),
            ("indexes", "SELECT * FROM pragma_index_list(?1)"),
            ("foreign_keys", "SELECT * FROM pragma_foreign_key_list(?1)"),
        ] {
            let resp = match self
                .read(&identity, &db, sql, std::slice::from_ref(&name))
                .await
            {
                Ok(resp) => resp,
                Err(message) => return Ok(Output::error(message)),
            };
            let columns = resp.columns.clone().unwrap_or_default();
            let rows = resp.rows.clone().unwrap_or_default();
            data.insert(
                section.to_string(),
                Value::Array(format::object_rows(&columns, &rows)),
            );
            text.push_str(&format!("{section}: {} row(s)\n", rows.len()));
        }
        if let Some(columns) = data.get("columns").and_then(Value::as_array)
            && columns.is_empty()
        {
            return Ok(Output::error(ToolError::not_found(format!(
                "no table or view named '{table}' in '{db}'"
            ))));
        }
        let mut result = CallToolResult::success(vec![rmcp::model::ContentBlock::text(
            text.trim_end().to_string(),
        )]);
        data.insert("db".into(), Value::String(db));
        data.insert("table".into(), Value::String(table));
        result.structured_content = Some(Value::Object(data));
        Ok(result)
    }

    #[tool(
        description = "Run a read-only SQLite query (SELECT/WITH/EXPLAIN) with bound \
                       parameters and return at most --max-rows rows.",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn read_query(
        &self,
        Parameters(ReadQuery {
            db,
            sql,
            params,
            limit,
        }): Parameters<ReadQuery>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, ErrorData> {
        let identity = match self.identity(&ctx) {
            Ok(id) => id,
            Err(message) => return Ok(Output::error(message)),
        };
        if sql.trim().is_empty() {
            return Err(ErrorData::invalid_params("sql must not be empty", None));
        }
        let resp = match self.read(&identity, &db, &sql, &params).await {
            Ok(resp) => resp,
            Err(message) => return Ok(Output::error(message)),
        };
        let cap = match limit {
            Some(n) => n.min(self.config.limits.max_rows),
            None => self.config.limits.max_rows,
        };
        Ok(format::read_output(&resp, cap).into_result())
    }

    #[tool(
        description = "Run one write statement (INSERT/UPDATE/DELETE/DDL) in its own \
                       transaction. Values go in `params`.",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            open_world_hint = false
        )
    )]
    async fn write_query(
        &self,
        Parameters(WriteQuery { db, sql, params }): Parameters<WriteQuery>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, ErrorData> {
        let identity = match self.identity(&ctx) {
            Ok(id) => id,
            Err(message) => return Ok(Output::error(message)),
        };
        if let Some(message) = self.write_refusal() {
            return Ok(Output::error(message));
        }
        if sql.trim().is_empty() {
            return Err(ErrorData::invalid_params("sql must not be empty", None));
        }
        let mut req = Request::new(OP_WRITE);
        req.db = Some(db);
        req.sql = Some(sql);
        req.params = non_empty(params);
        match self
            .call(&identity, req, self.config.limits.write_timeout)
            .await
        {
            Ok(resp) => Ok(format::write_output(&resp).into_result()),
            Err(message) => Ok(Output::error(message)),
        }
    }

    #[tool(
        description = "Run several write statements atomically: either every statement \
                       applies or none does. `params` binds to every statement.",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            open_world_hint = false
        )
    )]
    async fn write_batch(
        &self,
        Parameters(WriteBatch { db, sqls, params }): Parameters<WriteBatch>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, ErrorData> {
        let identity = match self.identity(&ctx) {
            Ok(id) => id,
            Err(message) => return Ok(Output::error(message)),
        };
        if let Some(message) = self.write_refusal() {
            return Ok(Output::error(message));
        }
        if sqls.is_empty() {
            return Err(ErrorData::invalid_params("sqls must not be empty", None));
        }
        let cap = self.config.limits.max_batch;
        if sqls.len() > cap {
            return Ok(Output::error(ToolError::gated(format!(
                "batch has {} statements but this server allows at most {cap} \
                 (--max-batch); split it into several calls",
                sqls.len()
            ))));
        }
        let mut req = Request::new(OP_WRITE_BATCH);
        req.db = Some(db);
        req.sqls = Some(sqls);
        req.params = non_empty(params);
        match self
            .call(&identity, req, self.config.limits.write_timeout)
            .await
        {
            Ok(resp) => Ok(format::write_output(&resp).into_result()),
            Err(message) => Ok(Output::error(message)),
        }
    }

    #[tool(
        description = "Create an empty database. Admin tool: needs an Admin account and \
                       the server started with --allow-admin.",
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            open_world_hint = false
        )
    )]
    async fn create_database(
        &self,
        Parameters(Database { db }): Parameters<Database>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, ErrorData> {
        let identity = match self.identity(&ctx) {
            Ok(id) => id,
            Err(message) => return Ok(Output::error(message)),
        };
        if let Some(message) = self.admin_refusal() {
            return Ok(Output::error(message));
        }
        let mut req = Request::new(OP_DB_CREATE);
        req.db = Some(db.clone());
        match self
            .call(&identity, req, self.config.limits.write_timeout)
            .await
        {
            Ok(_) => {
                let mut result = CallToolResult::success(vec![rmcp::model::ContentBlock::text(
                    format!("created database '{db}'"),
                )]);
                result.structured_content = Some(serde_json::json!({ "created": db }));
                Ok(result)
            }
            Err(message) => Ok(Output::error(message)),
        }
    }

    #[tool(
        description = "Delete a database and all its data. Irreversible: requires \
                       --allow-admin, an Admin account and confirm=true.",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            open_world_hint = false
        )
    )]
    async fn drop_database(
        &self,
        Parameters(DropDatabase { db, confirm }): Parameters<DropDatabase>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, ErrorData> {
        let identity = match self.identity(&ctx) {
            Ok(id) => id,
            Err(message) => return Ok(Output::error(message)),
        };
        if let Some(message) = self.admin_refusal() {
            return Ok(Output::error(message));
        }
        if !confirm {
            return Ok(Output::error(ToolError::confirm(format!(
                "refusing to drop '{db}': every row in it is lost and the deletion \
                 cannot be undone. Call again with confirm=true if that is intended."
            ))));
        }
        let mut req = Request::new(OP_DB_DROP);
        req.db = Some(db.clone());
        match self
            .call(&identity, req, self.config.limits.write_timeout)
            .await
        {
            Ok(_) => {
                let mut result = CallToolResult::success(vec![rmcp::model::ContentBlock::text(
                    format!("dropped database '{db}'"),
                )]);
                result.structured_content = Some(serde_json::json!({ "dropped": db }));
                Ok(result)
            }
            Err(message) => Ok(Output::error(message)),
        }
    }

    #[tool(
        description = "List backup snapshots, newest first. Omit `db` to see every \
                       database's snapshots. Admin tool.",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn list_backups(
        &self,
        Parameters(Backups { db }): Parameters<Backups>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, ErrorData> {
        let identity = match self.identity(&ctx) {
            Ok(id) => id,
            Err(message) => return Ok(Output::error(message)),
        };
        if let Some(message) = self.backup_refusal() {
            return Ok(Output::error(message));
        }
        let mut req = Request::new(OP_DB_BACKUPS);
        // No `db` lists every database's snapshots.
        req.db = db;
        match self
            .call(&identity, req, self.config.limits.read_timeout)
            .await
        {
            Ok(resp) => Ok(format::backups_output(&resp.backups.unwrap_or_default()).into_result()),
            Err(message) => Ok(Output::error(message)),
        }
    }

    #[tool(
        description = "Snapshot a database now: the cheapest way to make a write you are \
                       about to run undoable. Admin tool.",
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            open_world_hint = false
        )
    )]
    async fn backup_database(
        &self,
        Parameters(Database { db }): Parameters<Database>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, ErrorData> {
        let identity = match self.identity(&ctx) {
            Ok(id) => id,
            Err(message) => return Ok(Output::error(message)),
        };
        if let Some(message) = self.backup_refusal() {
            return Ok(Output::error(message));
        }
        let mut req = Request::new(OP_DB_BACKUP);
        req.db = Some(db.clone());
        match self
            .call(&identity, req, self.config.limits.read_timeout)
            .await
        {
            Ok(resp) => {
                let info = match resp.backup {
                    Some(info) => *info,
                    None => {
                        return Ok(Output::error(ToolError::new(
                            ErrorKind::Server,
                            "tinydb took no snapshot",
                        )));
                    }
                };
                let mut result = CallToolResult::success(vec![rmcp::model::ContentBlock::text(
                    format::backup_line(&info),
                )]);
                result.structured_content = Some(serde_json::json!({ "backup": info }));
                Ok(result)
            }
            Err(message) => Ok(Output::error(message)),
        }
    }

    #[tool(
        description = "Replace a database with a snapshot. Irreversible: the current \
                       contents are gone. Needs an Admin account, --allow-admin, \
                       confirm=true and a backup id from `list_backups`.",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            open_world_hint = false
        )
    )]
    async fn restore_database(
        &self,
        Parameters(RestoreBackup {
            db,
            backup,
            confirm,
        }): Parameters<RestoreBackup>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, ErrorData> {
        let identity = match self.identity(&ctx) {
            Ok(id) => id,
            Err(message) => return Ok(Output::error(message)),
        };
        if let Some(message) = self.backup_refusal() {
            return Ok(Output::error(message));
        }
        if let Some(message) = self.destructive_refusal() {
            return Ok(Output::error(message));
        }
        if !confirm {
            return Ok(Output::error(ToolError::confirm(format!(
                "refusing to restore '{db}' from '{backup}': its current contents are \
                 replaced and the change cannot be rolled back. Call again with \
                 confirm=true if that is intended."
            ))));
        }
        let mut req = Request::new(OP_DB_RESTORE);
        req.db = Some(db.clone());
        req.backup = Some(backup.clone());
        match self
            .call(&identity, req, self.config.limits.write_timeout)
            .await
        {
            Ok(resp) => {
                // tinydb snapshots the current state first, so the restore is
                // itself undoable.
                let mut text = format!("restored '{db}' from '{backup}'");
                let mut data = serde_json::json!({ "restored": db, "backup": backup });
                if let Some(undo) = resp.backup {
                    text.push_str(&format!("\nundo snapshot: {}", format::backup_line(&undo)));
                    data["undo"] = serde_json::json!(undo);
                }
                let mut result =
                    CallToolResult::success(vec![rmcp::model::ContentBlock::text(text)]);
                result.structured_content = Some(data);
                Ok(result)
            }
            Err(message) => Ok(Output::error(message)),
        }
    }

    #[tool(
        description = "Delete one backup snapshot. Irreversible. Needs an Admin account, \
                       --allow-admin, confirm=true and a backup id from `list_backups`.",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            open_world_hint = false
        )
    )]
    async fn delete_backup(
        &self,
        Parameters(DeleteBackup {
            db,
            backup,
            confirm,
        }): Parameters<DeleteBackup>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, ErrorData> {
        let identity = match self.identity(&ctx) {
            Ok(id) => id,
            Err(message) => return Ok(Output::error(message)),
        };
        if let Some(message) = self.backup_refusal() {
            return Ok(Output::error(message));
        }
        if let Some(message) = self.destructive_refusal() {
            return Ok(Output::error(message));
        }
        if !confirm {
            return Ok(Output::error(ToolError::confirm(format!(
                "refusing to delete snapshot '{backup}' of '{db}': a deleted snapshot \
                 cannot be recovered. Call again with confirm=true if that is intended."
            ))));
        }
        let mut req = Request::new(OP_DB_BACKUP_DELETE);
        req.db = Some(db.clone());
        req.backup = Some(backup.clone());
        match self
            .call(&identity, req, self.config.limits.write_timeout)
            .await
        {
            Ok(_) => {
                let mut result = CallToolResult::success(vec![rmcp::model::ContentBlock::text(
                    format!("deleted snapshot '{backup}' of '{db}'"),
                )]);
                result.structured_content =
                    Some(serde_json::json!({ "deleted": backup, "db": db }));
                Ok(result)
            }
            Err(message) => Ok(Output::error(message)),
        }
    }
}

impl TinyDb {
    pub fn gates(&self) -> crate::config::Gates {
        self.config.gates
    }

    /// Who is calling: the fixed identity in stdio mode, the request's
    /// `Authorization` header in HTTP mode.
    fn identity(&self, ctx: &RequestContext<RoleServer>) -> Result<Identity, ToolError> {
        if let Some(identity) = &self.config.target.credentials {
            return Ok(identity.clone());
        }
        identity_from_request(&self.config.auth, ctx).map_err(ToolError::credentials)
    }

    fn write_refusal(&self) -> Option<ToolError> {
        self.config.gates.read_only.then(|| {
            ToolError::gated(
                "refused: this server was started with --read-only, so no write can be \
                 sent to tinydb. Ask the operator to restart it without --read-only.",
            )
        })
    }

    fn admin_refusal(&self) -> Option<ToolError> {
        (!self.config.gates.allow_admin).then(|| {
            ToolError::gated(
                "refused: database lifecycle and backup tools are disabled. Ask the \
                 operator to restart this server with --allow-admin (and an Admin tinydb \
                 account).",
            )
        })
    }

    /// Every backup tool is Admin-only server-side, so `--allow-admin` gates
    /// them too; `--no-backup` drops them regardless.
    fn backup_refusal(&self) -> Option<ToolError> {
        if self.config.gates.no_backup {
            return Some(ToolError::gated(
                "refused: this server was started with --no-backup, so no backup can be \
                 listed, taken, restored or deleted. Ask the operator to restart it \
                 without --no-backup.",
            ));
        }
        self.admin_refusal()
    }

    /// The two backup calls that cannot be undone. Writes stay available, so
    /// `--read-only` is not what stops these.
    fn destructive_refusal(&self) -> Option<ToolError> {
        self.config.gates.no_destructive.then(|| {
            ToolError::gated(
                "refused: this server was started with --no-destructive, so restore_database \
                 and delete_backup are unavailable. Writes and new backups still work; ask \
                 the operator if a restore is really needed.",
            )
        })
    }

    async fn read(
        &self,
        identity: &Identity,
        db: &str,
        sql: &str,
        params: &[Value],
    ) -> Result<Response, ToolError> {
        let mut req = Request::new(OP_READ);
        req.db = Some(db.to_string());
        req.sql = Some(sql.to_string());
        req.params = non_empty(params.to_vec());
        self.call(identity, req, self.config.limits.read_timeout)
            .await
    }

    /// One request, timeout, and every failure rendered for the user. A
    /// transport failure is reported once; the next call reconnects. The kind
    /// comes from `ClientError`'s own variants, never from the message text.
    async fn call(
        &self,
        identity: &Identity,
        req: Request,
        timeout: Duration,
    ) -> Result<Response, ToolError> {
        self.backend.run(identity, req, timeout).await.map_err(|e| {
            let kind = match &e {
                ClientError::Auth { .. } => ErrorKind::Credentials,
                ClientError::Server { .. } => ErrorKind::Server,
                ClientError::Io(_) | ClientError::Protocol(_) => ErrorKind::Transport,
            };
            let message = if e.is_credentials_error() {
                format!("tinydb rejected these credentials: {e}")
            } else {
                e.to_string()
            };
            ToolError::new(kind, message)
        })
    }
}

fn non_empty(params: Vec<Value>) -> Option<Vec<Value>> {
    if params.is_empty() {
        None
    } else {
        Some(params)
    }
}

/// Only reachable in `--http` mode: a streamable-HTTP request carries its own
/// headers, so one process can serve several users. Over stdio there is no such
/// channel, which is why stdio mode needs `--server`/`--user`/`--token`.
///
/// With [`crate::auth::Auth::Token`] the transport middleware has already
/// validated the token and put the [`Identity`] into the request extensions, so
/// this never re-parses the header: a value shaped like `USER:PASSWORD` cannot
/// impersonate anybody when the server is in token mode.
#[cfg(feature = "http")]
fn identity_from_request(
    auth: &crate::auth::Auth,
    ctx: &RequestContext<RoleServer>,
) -> Result<Identity, String> {
    let parts = ctx.extensions.get::<http::request::Parts>();
    if let Some(identity) = parts.and_then(|p| p.extensions.get::<Identity>()) {
        return Ok(identity.clone());
    }
    match (auth, parts) {
        (crate::auth::Auth::Password, Some(parts)) => {
            let raw = parts
                .headers
                .get(http::header::AUTHORIZATION)
                .ok_or_else(|| missing_credentials(auth))?
                .to_str()
                .map_err(|_| "invalid Authorization header".to_string())?;
            parse_authorization(raw)
        }
        _ => Err(missing_credentials(auth)),
    }
}

/// Without the `http` feature there is no per-request channel, so a server
/// configured without a fixed identity can only refuse.
#[cfg(not(feature = "http"))]
fn identity_from_request(
    auth: &crate::auth::Auth,
    _ctx: &RequestContext<RoleServer>,
) -> Result<Identity, String> {
    Err(missing_credentials(auth))
}

fn missing_credentials(auth: &crate::auth::Auth) -> String {
    match auth {
        crate::auth::Auth::Password => {
            "no credentials for this request: send `Authorization: Bearer USER:PASSWORD` \
             (this server was started with --http, so every request must identify its user)"
                .to_string()
        }
        crate::auth::Auth::Token(_) => {
            "no credentials for this request: send `Authorization: Bearer <token>` \
             (the token must be listed in this server's --token-file)"
                .to_string()
        }
    }
}

/// Parse `Bearer USER:PASSWORD` (or `Basic base64`-free equivalents). The
/// scheme is accepted case-insensitively; the first `:` splits the pair.
#[cfg(any(feature = "http", test))]
fn parse_authorization(value: &str) -> Result<Identity, String> {
    let value = value.trim();
    let (scheme, rest) = value
        .split_once(' ')
        .ok_or_else(|| "Authorization header must be `Bearer USER:PASSWORD`".to_string())?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return Err(format!(
            "unsupported Authorization scheme '{scheme}': use `Bearer USER:PASSWORD`"
        ));
    }
    let rest = rest.trim();
    let (user, password) = rest
        .split_once(':')
        .ok_or_else(|| "Authorization header must be `Bearer USER:PASSWORD`".to_string())?;
    if user.is_empty() || password.is_empty() {
        return Err("Authorization header must be `Bearer USER:PASSWORD`".to_string());
    }
    Ok(Identity {
        user: user.to_string(),
        password: password.to_string(),
    })
}

#[tool_handler(
    name = "tinydb",
    instructions = "\
tinydb is a SQLite-backed database server. Call `server_status` first: it reports the \
limits and safety gates this server was started with.

Reads: `list_databases`, `list_tables`, `describe_table`, then `read_query` with ordinary \
SQLite SQL (SELECT/WITH/EXPLAIN). Always pass values in `params` instead of splicing them \
into the SQL text.

Writes take effect immediately and cannot be undone. Use `write_batch` when several \
statements must succeed or fail together, and `backup_database` first when a write is \
worth being able to undo.

`list_backups`, `backup_database`, `restore_database` and `delete_backup` snapshot and \
restore databases. The last two are irreversible and need `confirm: true`.

Databases whose name starts with '#' are admin-only; names starting with '~' are read-only \
for non-admin accounts. `list_databases` only shows what your account can open.

A failed call returns the message as text plus `structuredContent.error = { kind, \
message }`. `kind` is one of `gated` (a safety flag refuses; only the operator can \
change it), `confirm` (a destructive call without `confirm: true`), `credentials`, \
`server` (tinydb said no: a SQL error or `forbidden`), `transport` (the call never \
reached tinydb; the next call reconnects) or `not_found`."
)]
impl ServerHandler for TinyDb {}

#[cfg(test)]
mod tests {
    use super::*;
    use rmcp::model::CallToolRequestParams;
    use rmcp::service::RunningService;
    use rmcp::{RoleClient, ServiceExt};
    use serde_json::json;
    use tinydb_client_lib::Client as RawClient;
    use tinydb_proto_lib::testing::FakeAccount;
    use tinydb_proto_lib::{BackupInfo, OP_LOGIN, decode_request, encode_response};
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    use crate::config::{Gates, Limits, Target};
    use crate::session::Backend;

    const MAX_ROWS: usize = 3;
    const MAX_BATCH: usize = 2;

    fn alice() -> Identity {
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
            credentials: Some(alice()),
            max_sessions: 4,
        }
    }

    fn config(gates: Gates) -> Arc<Config> {
        Arc::new(Config {
            target: target(),
            gates,
            limits: Limits {
                max_rows: MAX_ROWS,
                max_batch: MAX_BATCH,
                read_timeout: Duration::from_secs(2),
                write_timeout: Duration::from_secs(2),
            },
            auth: crate::auth::Auth::Password,
            public_url: None,
        })
    }

    fn read_only() -> Gates {
        Gates {
            read_only: true,
            allow_admin: false,
            no_backup: false,
            no_destructive: false,
        }
    }

    fn writable() -> Gates {
        Gates {
            read_only: false,
            allow_admin: false,
            no_backup: false,
            no_destructive: false,
        }
    }

    fn admin() -> Gates {
        Gates {
            read_only: false,
            allow_admin: true,
            no_backup: false,
            no_destructive: false,
        }
    }

    fn admin_without_backups() -> Gates {
        Gates {
            no_backup: true,
            ..admin()
        }
    }

    /// Writes and backups work, only the two irreversible calls refuse.
    fn admin_without_destruction() -> Gates {
        Gates {
            no_destructive: true,
            ..admin()
        }
    }

    /// A scripted tinydb: answers `login` with the Admin role, then hands out
    /// `replies` in order and records every request it saw.
    /// Requests are recorded in a shared vector rather than returned from the
    /// task, so a test can inspect them without the task having to finish.
    type Seen = Arc<std::sync::Mutex<Vec<Request>>>;

    /// The passwords the scripted server accepts.
    const PASSWORDS: &[&str] = &["pw", "s3cret"];

    fn script(replies: Vec<Response>) -> (RawClient<tokio::io::DuplexStream>, Seen) {
        let (client_side, server_side) = tokio::io::duplex(64 * 1024);
        let (mut rd, mut wr) = tokio::io::split(server_side);
        let seen: Seen = Arc::default();
        let recorder = seen.clone();
        tokio::spawn(async move {
            let mut lines = BufReader::new(&mut rd);
            let mut pending = replies.into_iter();
            let mut logged_in = false;
            let mut account = FakeAccount::with_passwords(PASSWORDS).with_role("Admin");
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
                recorder.lock().unwrap().push(req);
                if wr
                    .write_all(encode_response(&reply).unwrap().as_bytes())
                    .await
                    .is_err()
                {
                    break;
                }
            }
        });
        (RawClient::new(client_side), seen)
    }

    /// An end-to-end pair: a real MCP client talking to this server over an
    /// in-memory transport, backed by the scripted tinydb.
    struct Harness {
        client: RunningService<RoleClient, ()>,
        seen: Seen,
        _server: tokio::task::JoinHandle<()>,
    }

    /// A scripted tinydb that refuses the login exchange: the client must see a
    /// credentials error, not a server or transport one.
    fn script_rejecting_login() -> (RawClient<tokio::io::DuplexStream>, Seen) {
        let (client_side, server_side) = tokio::io::duplex(4096);
        tokio::spawn(async move {
            let (mut rd, mut wr) = tokio::io::split(server_side);
            let mut lines = BufReader::new(&mut rd);
            let mut line = String::new();
            if lines.read_line(&mut line).await.unwrap_or(0) == 0 {
                return;
            }
            let req = decode_request(line.trim_end()).unwrap();
            let reply = Response::err(req.id, "invalid credentials");
            let _ = wr
                .write_all(encode_response(&reply).unwrap().as_bytes())
                .await;
        });
        (RawClient::new(client_side), Seen::default())
    }

    impl Harness {
        async fn new(gates: Gates, replies: Vec<Response>) -> Self {
            let (tinydb, seen) = script(replies);
            Self::with_clients(gates, vec![tinydb], seen).await
        }

        /// The tinydb account's password is wrong: every call fails at login.
        async fn rejecting_login(gates: Gates) -> Self {
            let (tinydb, seen) = script_rejecting_login();
            Self::with_clients(gates, vec![tinydb], seen).await
        }

        /// Nothing to connect to: every call fails to reach tinydb.
        async fn without_tinydb(gates: Gates) -> Self {
            Self::with_clients(gates, vec![], Seen::default()).await
        }

        async fn with_clients(
            gates: Gates,
            clients: Vec<RawClient<tokio::io::DuplexStream>>,
            seen: Seen,
        ) -> Self {
            let backend = Arc::new(Backend::with_fake(target(), clients));
            let tool = TinyDb::new(config(gates), backend);
            let (server_io, client_io) = tokio::io::duplex(64 * 1024);
            // Both sides handshake at once: the server waits for `initialize`,
            // the client sends it.
            let server = tokio::spawn(async move {
                if let Ok(running) = tool.serve(server_io).await {
                    let _ = running.waiting().await;
                }
            });
            let client = ().serve(client_io).await.expect("client handshake");
            Self {
                client,
                seen,
                _server: server,
            }
        }

        async fn call(&self, name: &str, args: Value) -> CallToolResult {
            let arguments = args.as_object().cloned().unwrap_or_default();
            self.client
                .call_tool(CallToolRequestParams::new(name.to_string()).with_arguments(arguments))
                .await
                .expect("tools/call")
        }
    }

    impl Harness {
        /// Every request the scripted tinydb saw, in order.
        async fn tinydb_saw(&self) -> Vec<Request> {
            // Let any in-flight write land before reading the log.
            tokio::task::yield_now().await;
            self.seen.lock().unwrap().clone()
        }

        /// Like [`Self::call`], but a protocol error surfaces instead of panicking.
        async fn try_call(
            &self,
            name: &str,
            args: Value,
        ) -> Result<CallToolResult, rmcp::ServiceError> {
            let arguments = args.as_object().cloned().unwrap_or_default();
            self.client
                .call_tool(CallToolRequestParams::new(name.to_string()).with_arguments(arguments))
                .await
        }
    }

    fn text(result: &CallToolResult) -> String {
        result
            .content
            .iter()
            .filter_map(|c| c.as_text().map(|t| t.text.clone()))
            .collect::<Vec<_>>()
            .join("\n")
    }

    fn failed(result: &CallToolResult) -> bool {
        result.is_error.unwrap_or(false)
    }

    /// The machine-readable reason a tool call failed.
    fn kind(result: &CallToolResult) -> String {
        result
            .structured_content
            .as_ref()
            .expect("structured error")["error"]["kind"]
            .as_str()
            .expect("error.kind")
            .to_string()
    }

    // --- authorization parsing -------------------------------------------

    #[test]
    fn parses_bearer_credentials() {
        assert_eq!(
            parse_authorization("Bearer alice:s3cret").unwrap(),
            Identity {
                user: "alice".into(),
                password: "s3cret".into()
            }
        );
        assert_eq!(
            parse_authorization("bearer  bob:pw").unwrap(),
            Identity {
                user: "bob".into(),
                password: "pw".into()
            }
        );
        // Only the first colon splits, so passwords may contain colons.
        assert_eq!(
            parse_authorization("Bearer alice:a:b").unwrap().password,
            "a:b"
        );
    }

    #[test]
    fn rejects_malformed_authorization() {
        assert!(parse_authorization("alice:pw").is_err());
        assert!(parse_authorization("Basic YWxpY2U6cHc=").is_err());
        assert!(parse_authorization("Bearer alice").is_err());
        assert!(parse_authorization("Bearer :pw").is_err());
        assert!(parse_authorization("Bearer alice:").is_err());
    }

    // --- tool catalogue ---------------------------------------------------

    #[tokio::test]
    async fn lists_every_tool_with_a_schema() {
        let harness = Harness::new(writable(), vec![]).await;
        let tools = harness.client.list_all_tools().await.unwrap();
        let names: Vec<&str> = tools.iter().map(|t| t.name.as_ref()).collect();
        for want in [
            "server_status",
            "server_stats",
            "list_databases",
            "list_tables",
            "describe_table",
            "read_query",
            "write_query",
            "write_batch",
            "create_database",
            "drop_database",
            "list_backups",
            "backup_database",
            "restore_database",
            "delete_backup",
        ] {
            assert!(names.contains(&want), "missing tool {want} in {names:?}");
        }
        let read = tools.iter().find(|t| t.name == "read_query").unwrap();
        assert_eq!(
            read.annotations.as_ref().and_then(|a| a.read_only_hint),
            Some(true)
        );
        let write = tools.iter().find(|t| t.name == "write_query").unwrap();
        assert_eq!(
            write.annotations.as_ref().and_then(|a| a.destructive_hint),
            Some(true)
        );
        assert!(read.description.is_some());
        assert!(read.input_schema.get("properties").is_some());
    }

    // --- gates ------------------------------------------------------------

    #[tokio::test]
    async fn write_tools_refuse_when_read_only() {
        let harness = Harness::new(read_only(), vec![]).await;
        for (name, args) in [
            ("write_query", json!({"db": "shop", "sql": "DELETE FROM t"})),
            (
                "write_batch",
                json!({"db": "shop", "sqls": ["DELETE FROM t"]}),
            ),
        ] {
            let result = harness.call(name, args).await;
            assert!(failed(&result), "{name} should refuse");
            assert!(text(&result).contains("--read-only"), "{}", text(&result));
        }
        // Nothing reached tinydb.
        assert!(harness.tinydb_saw().await.is_empty());
    }

    #[tokio::test]
    async fn admin_tools_refuse_without_the_flag() {
        let harness = Harness::new(writable(), vec![]).await;
        for (name, args) in [
            ("create_database", json!({"db": "x"})),
            ("drop_database", json!({"db": "x", "confirm": true})),
        ] {
            let result = harness.call(name, args).await;
            assert!(failed(&result), "{name} should refuse");
            assert!(text(&result).contains("--allow-admin"), "{}", text(&result));
        }
        assert!(harness.tinydb_saw().await.is_empty());
    }

    #[tokio::test]
    async fn drop_requires_confirmation() {
        let harness = Harness::new(admin(), vec![]).await;
        let result = harness
            .call("drop_database", json!({"db": "shop", "confirm": false}))
            .await;
        assert!(failed(&result));
        assert!(text(&result).contains("confirm=true"), "{}", text(&result));
    }

    #[tokio::test]
    async fn drop_with_confirmation_sends_db_drop() {
        let harness = Harness::new(admin(), vec![Response::ok(0)]).await;
        let result = harness
            .call("drop_database", json!({"db": "shop", "confirm": true}))
            .await;
        assert!(!failed(&result), "{}", text(&result));
        assert!(text(&result).contains("dropped database 'shop'"));
        let structured = result.structured_content.unwrap();
        assert_eq!(structured["dropped"], json!("shop"));

        let seen = harness.tinydb_saw().await;
        let last = seen.last().unwrap();
        assert_eq!(last.op, OP_DB_DROP);
        assert_eq!(last.db.as_deref(), Some("shop"));
    }

    #[tokio::test]
    async fn create_database_sends_db_create() {
        let harness = Harness::new(admin(), vec![Response::ok(0)]).await;
        let result = harness.call("create_database", json!({"db": "shop"})).await;
        assert!(!failed(&result), "{}", text(&result));
        let seen = harness.tinydb_saw().await;
        assert_eq!(seen.last().unwrap().op, OP_DB_CREATE);
    }

    // --- backups ----------------------------------------------------------

    fn snapshot(id: &str, db: &str, bytes: u64) -> BackupInfo {
        BackupInfo {
            id: id.into(),
            db: db.into(),
            bytes,
            created_ms: 1_700_000_000_000,
        }
    }

    fn backup_tool_calls() -> Vec<(&'static str, Value)> {
        vec![
            ("list_backups", json!({})),
            ("backup_database", json!({"db": "shop"})),
            (
                "restore_database",
                json!({"db": "shop", "backup": "b1", "confirm": true}),
            ),
            (
                "delete_backup",
                json!({"db": "shop", "backup": "b1", "confirm": true}),
            ),
        ]
    }

    #[tokio::test]
    async fn backup_tools_refuse_without_the_admin_flag() {
        let harness = Harness::new(writable(), vec![]).await;
        for (name, args) in backup_tool_calls() {
            let result = harness.call(name, args).await;
            assert!(failed(&result), "{name} should refuse");
            assert!(
                text(&result).contains("--allow-admin"),
                "{name}: {}",
                text(&result)
            );
        }
        assert!(harness.tinydb_saw().await.is_empty());
    }

    #[tokio::test]
    async fn no_backup_refuses_every_backup_tool() {
        let harness = Harness::new(admin_without_backups(), vec![]).await;
        for (name, args) in backup_tool_calls() {
            let result = harness.call(name, args).await;
            assert!(failed(&result), "{name} should refuse");
            assert!(
                text(&result).contains("--no-backup"),
                "{name}: {}",
                text(&result)
            );
        }
        // Not even the admin tools went away.
        assert!(harness.tinydb_saw().await.is_empty());
    }

    #[tokio::test]
    async fn no_destructive_keeps_writes_and_new_backups() {
        let mut write = Response::ok(0);
        write.rows_affected = Some(1);
        let mut created = Response::ok(0);
        created.backup = Some(Box::new(snapshot("snap-1", "shop", 4096)));
        let harness = Harness::new(admin_without_destruction(), vec![write, created]).await;

        let wrote = harness
            .call("write_query", json!({"db": "shop", "sql": "DELETE FROM t"}))
            .await;
        assert!(!failed(&wrote), "{}", text(&wrote));

        let backed = harness.call("backup_database", json!({"db": "shop"})).await;
        assert!(!failed(&backed), "{}", text(&backed));

        for (name, args) in [
            (
                "restore_database",
                json!({"db": "shop", "backup": "snap-1", "confirm": true}),
            ),
            (
                "delete_backup",
                json!({"db": "shop", "backup": "snap-1", "confirm": true}),
            ),
        ] {
            let result = harness.call(name, args).await;
            assert!(failed(&result), "{name} should refuse");
            assert!(
                text(&result).contains("--no-destructive"),
                "{name}: {}",
                text(&result)
            );
        }

        let seen = harness.tinydb_saw().await;
        let ops: Vec<&str> = seen.iter().map(|r| r.op.as_str()).collect();
        assert!(ops.contains(&OP_WRITE), "{ops:?}");
        assert!(ops.contains(&OP_DB_BACKUP), "{ops:?}");
        assert!(!ops.contains(&OP_DB_RESTORE), "{ops:?}");
        assert!(!ops.contains(&OP_DB_BACKUP_DELETE), "{ops:?}");
    }

    #[tokio::test]
    async fn backup_database_reports_the_new_snapshot() {
        let mut ok = Response::ok(0);
        ok.backup = Some(Box::new(snapshot("snap-1", "shop", 4096)));
        let harness = Harness::new(admin(), vec![ok]).await;
        let result = harness.call("backup_database", json!({"db": "shop"})).await;
        assert!(!failed(&result), "{}", text(&result));
        assert!(
            text(&result).contains("snap-1") && text(&result).contains("4096 bytes"),
            "{}",
            text(&result)
        );
        let structured = result.structured_content.unwrap();
        assert_eq!(structured["backup"]["id"], json!("snap-1"));
        assert_eq!(harness.tinydb_saw().await.last().unwrap().op, OP_DB_BACKUP);
    }

    #[tokio::test]
    async fn list_backups_can_ask_for_every_database() {
        let mut ok = Response::ok(0);
        ok.backups = Some(vec![
            snapshot("snap-2", "shop", 10),
            snapshot("snap-1", "shop", 20),
        ]);
        let harness = Harness::new(admin(), vec![ok]).await;
        let result = harness.call("list_backups", json!({})).await;
        assert!(!failed(&result), "{}", text(&result));
        assert!(text(&result).contains("(2 backups)"), "{}", text(&result));
        let structured = result.structured_content.unwrap();
        assert_eq!(structured["backups"].as_array().unwrap().len(), 2);
        assert_eq!(structured["backups"][0]["id"], json!("snap-2"));

        let seen = harness.tinydb_saw().await;
        let list = seen.iter().find(|r| r.op == OP_DB_BACKUPS).unwrap();
        assert!(list.db.is_none(), "no db asks for every database");
    }

    #[tokio::test]
    async fn list_backups_narrows_to_one_database() {
        let mut ok = Response::ok(0);
        ok.backups = Some(vec![]);
        let harness = Harness::new(admin(), vec![ok]).await;
        let result = harness.call("list_backups", json!({"db": "shop"})).await;
        assert!(!failed(&result), "{}", text(&result));
        assert!(text(&result).contains("(no backups)"), "{}", text(&result));
        let seen = harness.tinydb_saw().await;
        assert_eq!(seen.last().unwrap().db.as_deref(), Some("shop"));
    }

    #[tokio::test]
    async fn restore_and_delete_require_confirmation() {
        let harness = Harness::new(admin(), vec![]).await;
        for (name, args) in [
            (
                "restore_database",
                json!({"db": "shop", "backup": "snap-1", "confirm": false}),
            ),
            (
                "delete_backup",
                json!({"db": "shop", "backup": "snap-1", "confirm": false}),
            ),
        ] {
            let result = harness.call(name, args).await;
            assert!(failed(&result), "{name} should refuse");
            assert!(
                text(&result).contains("confirm=true"),
                "{name}: {}",
                text(&result)
            );
        }
        assert!(harness.tinydb_saw().await.is_empty());
    }

    #[tokio::test]
    async fn restore_reports_the_undo_snapshot_it_sends_and_gets_back() {
        let mut ok = Response::ok(0);
        ok.backup = Some(Box::new(snapshot("undo-1", "shop", 8)));
        let harness = Harness::new(admin(), vec![ok]).await;
        let result = harness
            .call(
                "restore_database",
                json!({"db": "shop", "backup": "snap-1", "confirm": true}),
            )
            .await;
        assert!(!failed(&result), "{}", text(&result));
        let body = text(&result);
        assert!(body.contains("restored 'shop' from 'snap-1'"), "{body}");
        assert!(body.contains("undo snapshot: shop  undo-1"), "{body}");
        let structured = result.structured_content.unwrap();
        assert_eq!(structured["undo"]["id"], json!("undo-1"));

        let seen = harness.tinydb_saw().await;
        let restore = seen.iter().find(|r| r.op == OP_DB_RESTORE).unwrap();
        assert_eq!(restore.backup.as_deref(), Some("snap-1"));
        assert_eq!(restore.db.as_deref(), Some("shop"));
    }

    #[tokio::test]
    async fn delete_backup_sends_db_backup_delete() {
        let harness = Harness::new(admin(), vec![Response::ok(0)]).await;
        let result = harness
            .call(
                "delete_backup",
                json!({"db": "shop", "backup": "snap-1", "confirm": true}),
            )
            .await;
        assert!(!failed(&result), "{}", text(&result));
        assert!(
            text(&result).contains("deleted snapshot 'snap-1' of 'shop'"),
            "{}",
            text(&result)
        );
        let seen = harness.tinydb_saw().await;
        let delete = seen.iter().find(|r| r.op == OP_DB_BACKUP_DELETE).unwrap();
        assert_eq!(delete.backup.as_deref(), Some("snap-1"));
    }

    // --- stats ------------------------------------------------------------

    #[tokio::test]
    async fn server_stats_returns_the_counters() {
        let mut ok = Response::ok(0);
        ok.stats = Some(json!({"reads": {"total": 3, "errors": 1}}));
        let harness = Harness::new(writable(), vec![ok]).await;
        let result = harness.call("server_stats", json!({})).await;
        assert!(!failed(&result), "{}", text(&result));
        assert!(text(&result).contains("\"total\": 3"), "{}", text(&result));
        let structured = result.structured_content.unwrap();
        assert_eq!(structured["reads"]["total"], json!(3));
        assert_eq!(structured["reads"]["errors"], json!(1));
    }

    // --- reads ------------------------------------------------------------

    #[tokio::test]
    async fn server_status_reports_gates_role_and_connection() {
        let mut ok = Response::ok(0);
        ok.stats = Some(json!({}));
        let harness = Harness::new(read_only(), vec![ok]).await;
        let result = harness.call("server_status", json!({})).await;
        let body = text(&result);
        assert!(body.contains("read-only: true"), "{body}");
        assert!(body.contains("role: Admin"), "{body}");
        assert!(body.contains("connection: ok"), "{body}");
        assert!(
            body.contains("write_query and write_batch will refuse"),
            "{body}"
        );
        assert!(body.contains("backup tools: true"), "{body}");
        assert!(body.contains("destructive tools: true"), "{body}");
    }

    #[tokio::test]
    async fn server_status_names_the_backup_and_destructive_gates() {
        let mut ok = Response::ok(0);
        ok.stats = Some(json!({}));
        let harness = Harness::new(admin_without_destruction(), vec![ok]).await;
        let result = harness.call("server_status", json!({})).await;
        let body = text(&result);
        assert!(body.contains("backup tools: true"), "{body}");
        assert!(body.contains("destructive tools: false"), "{body}");
        assert!(
            body.contains("restore_database and delete_backup will refuse"),
            "{body}"
        );
        let structured = result.structured_content.unwrap();
        assert_eq!(structured["destructive_tools"], json!(false));

        let mut ok = Response::ok(0);
        ok.stats = Some(json!({}));
        let harness = Harness::new(admin_without_backups(), vec![ok]).await;
        let result = harness.call("server_status", json!({})).await;
        let body = text(&result);
        assert!(body.contains("backup tools: false"), "{body}");
        assert!(body.contains("every backup tool will refuse"), "{body}");
    }

    #[tokio::test]
    async fn server_status_reports_the_session_cache() {
        let mut ok = Response::ok(0);
        ok.stats = Some(json!({}));
        let harness = Harness::new(writable(), vec![ok]).await;
        let result = harness.call("server_status", json!({})).await;
        let body = text(&result);
        assert!(body.contains("max sessions: 4"), "{body}");
        assert!(
            body.contains("sessions cached: 1 (connections opened: 1)"),
            "one identity, one connection: {body}"
        );
        let structured = result.structured_content.unwrap();
        assert_eq!(structured["max_sessions"], json!(4));
        assert_eq!(structured["sessions"], json!(1));
        assert_eq!(structured["connections"], json!(1));
    }

    #[tokio::test]
    async fn list_databases_returns_the_names() {
        let mut ok = Response::ok(0);
        ok.databases = Some(vec!["#users".into(), "shop".into()]);
        let harness = Harness::new(writable(), vec![ok]).await;
        let result = harness.call("list_databases", json!({})).await;
        assert!(!failed(&result), "{}", text(&result));
        assert_eq!(
            result.structured_content.unwrap()["databases"],
            json!(["#users", "shop"])
        );
        assert_eq!(harness.tinydb_saw().await.last().unwrap().op, OP_DB_LIST);
    }

    #[tokio::test]
    async fn read_query_binds_params_and_clamps_the_limit() {
        let mut ok = Response::ok(0);
        ok.columns = Some(vec!["id".into()]);
        ok.rows = Some((0..5).map(|i| vec![json!(i)]).collect());
        ok.row_count = Some(5);
        let harness = Harness::new(writable(), vec![ok]).await;

        let result = harness
            .call(
                "read_query",
                json!({
                    "db": "shop",
                    "sql": "SELECT id FROM t WHERE name = ?1",
                    "params": ["x' OR 1=1 --"],
                    // Above --max-rows: the server cap wins.
                    "limit": 999
                }),
            )
            .await;
        assert!(!failed(&result), "{}", text(&result));
        let structured = result.structured_content.unwrap();
        assert_eq!(structured["rows"].as_array().unwrap().len(), MAX_ROWS);
        assert_eq!(structured["row_count"], json!(5));
        assert_eq!(structured["truncated"], json!(true));

        let seen = harness.tinydb_saw().await;
        let read = seen.iter().find(|r| r.op == OP_READ).unwrap();
        assert_eq!(read.db.as_deref(), Some("shop"));
        assert_eq!(
            read.sql.as_deref(),
            Some("SELECT id FROM t WHERE name = ?1")
        );
        assert_eq!(read.params.as_ref().unwrap()[0], json!("x' OR 1=1 --"));
    }

    #[tokio::test]
    async fn read_query_limit_can_only_lower_the_cap() {
        let mut ok = Response::ok(0);
        ok.columns = Some(vec!["id".into()]);
        ok.rows = Some((0..5).map(|i| vec![json!(i)]).collect());
        ok.row_count = Some(5);
        let harness = Harness::new(writable(), vec![ok]).await;
        let result = harness
            .call(
                "read_query",
                json!({"db": "shop", "sql": "SELECT id FROM t", "limit": 1}),
            )
            .await;
        let structured = result.structured_content.unwrap();
        assert_eq!(structured["rows"].as_array().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn read_query_rejects_an_empty_statement() {
        let harness = Harness::new(writable(), vec![]).await;
        // invalid_params is a protocol error, not a tool-level result.
        let err = harness
            .try_call("read_query", json!({"db": "shop", "sql": "   "}))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("sql must not be empty"), "{err}");
    }

    #[tokio::test]
    async fn server_refusals_are_passed_through_verbatim() {
        let harness = Harness::new(
            writable(),
            vec![Response::err(0, "forbidden: #users is admin-only")],
        )
        .await;
        let result = harness.call("list_tables", json!({"db": "#users"})).await;
        assert!(failed(&result));
        assert!(
            text(&result).contains("forbidden: #users is admin-only"),
            "{}",
            text(&result)
        );
    }

    #[tokio::test]
    async fn list_tables_queries_sqlite_master() {
        let mut ok = Response::ok(0);
        ok.columns = Some(vec!["name".into(), "type".into()]);
        ok.rows = Some(vec![vec![json!("t"), json!("table")]]);
        ok.row_count = Some(1);
        let harness = Harness::new(writable(), vec![ok]).await;
        let result = harness.call("list_tables", json!({"db": "shop"})).await;
        assert!(!failed(&result), "{}", text(&result));
        let seen = harness.tinydb_saw().await;
        let read = seen.iter().find(|r| r.op == OP_READ).unwrap();
        assert!(read.sql.as_ref().unwrap().contains("sqlite_master"));
    }

    #[tokio::test]
    async fn describe_table_reports_an_unknown_table() {
        let empty = |columns: &[&str]| {
            let mut r = Response::ok(0);
            r.columns = Some(columns.iter().map(|c| c.to_string()).collect());
            r.rows = Some(vec![]);
            r
        };
        let harness = Harness::new(
            writable(),
            vec![
                empty(&["cid", "name"]),
                empty(&["seq", "name"]),
                empty(&["id", "seq"]),
            ],
        )
        .await;
        let result = harness
            .call("describe_table", json!({"db": "shop", "table": "nope"}))
            .await;
        assert!(failed(&result));
        assert!(
            text(&result).contains("no table or view named 'nope'"),
            "{}",
            text(&result)
        );
    }

    #[tokio::test]
    async fn describe_table_combines_columns_indexes_and_keys() {
        let table = |columns: &[&str], rows: Vec<Vec<Value>>| {
            let mut r = Response::ok(0);
            r.columns = Some(columns.iter().map(|c| c.to_string()).collect());
            r.row_count = Some(rows.len());
            r.rows = Some(rows);
            r
        };
        let harness = Harness::new(
            writable(),
            vec![
                table(
                    &["cid", "name", "type", "notnull", "dflt_value", "pk"],
                    vec![vec![
                        json!(0),
                        json!("id"),
                        json!("INTEGER"),
                        json!(0),
                        Value::Null,
                        json!(1),
                    ]],
                ),
                table(
                    &["seq", "name", "unique"],
                    vec![vec![json!(0), json!("idx_id"), json!(0)]],
                ),
                table(&["id", "seq"], vec![]),
            ],
        )
        .await;
        let result = harness
            .call("describe_table", json!({"db": "shop", "table": "t"}))
            .await;
        assert!(!failed(&result), "{}", text(&result));
        let structured = result.structured_content.unwrap();
        assert_eq!(structured["columns"][0]["name"], json!("id"));
        assert_eq!(structured["indexes"][0]["name"], json!("idx_id"));
        assert_eq!(structured["foreign_keys"], json!([]));

        // The table name is bound, never interpolated into the SQL.
        let seen = harness.tinydb_saw().await;
        let reads: Vec<_> = seen.iter().filter(|r| r.op == OP_READ).collect();
        assert_eq!(reads.len(), 3);
        for read in reads {
            assert!(!read.sql.as_ref().unwrap().contains("'t'"));
            assert_eq!(read.params.as_ref().unwrap()[0], json!("t"));
        }
    }

    // --- writes -----------------------------------------------------------

    #[tokio::test]
    async fn write_query_reports_rows_affected() {
        let mut ok = Response::ok(0);
        ok.rows_affected = Some(4);
        ok.last_insert_rowid = Some(11);
        let harness = Harness::new(writable(), vec![ok]).await;
        let result = harness
            .call(
                "write_query",
                json!({"db": "shop", "sql": "UPDATE t SET n = 1"}),
            )
            .await;
        assert!(!failed(&result), "{}", text(&result));
        assert!(
            text(&result).contains("rows_affected=4"),
            "{}",
            text(&result)
        );

        let seen = harness.tinydb_saw().await;
        let write = seen.iter().find(|r| r.op == OP_WRITE).unwrap();
        assert!(
            write.params.is_none(),
            "empty params are omitted on the wire"
        );
    }

    #[tokio::test]
    async fn write_batch_reports_statements() {
        let mut ok = Response::ok(0);
        ok.rows_affected = Some(2);
        ok.last_insert_rowid = Some(7);
        ok.statements = Some(2);
        let harness = Harness::new(writable(), vec![ok]).await;
        let result = harness
            .call(
                "write_batch",
                json!({"db": "shop", "sqls": ["INSERT INTO t VALUES(1)", "INSERT INTO t VALUES(2)"]}),
            )
            .await;
        assert!(!failed(&result), "{}", text(&result));
        assert!(text(&result).contains("statements=2"), "{}", text(&result));
        let structured = result.structured_content.unwrap();
        assert_eq!(structured["statements"], json!(2));

        let seen = harness.tinydb_saw().await;
        let batch = seen.iter().find(|r| r.op == OP_WRITE_BATCH).unwrap();
        assert_eq!(batch.sqls.as_ref().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn batch_over_the_cap_is_refused_locally() {
        let harness = Harness::new(writable(), vec![]).await;
        let sqls: Vec<String> = (0..MAX_BATCH + 1)
            .map(|i| format!("DELETE FROM t{i}"))
            .collect();
        let result = harness
            .call("write_batch", json!({"db": "shop", "sqls": sqls}))
            .await;
        assert!(failed(&result));
        assert!(
            text(&result).contains(&format!("at most {MAX_BATCH}")),
            "{}",
            text(&result)
        );
    }

    #[tokio::test]
    async fn a_sql_error_does_not_break_the_next_call() {
        let mut ok = Response::ok(0);
        ok.rows_affected = Some(0);
        let harness =
            Harness::new(writable(), vec![Response::err(0, "no such table: t"), ok]).await;

        let first = harness
            .call("write_query", json!({"db": "shop", "sql": "DELETE FROM t"}))
            .await;
        assert!(failed(&first));
        assert!(
            text(&first).contains("no such table: t"),
            "{}",
            text(&first)
        );

        // The connection survived, so this reuses it instead of re-logging in.
        let second = harness
            .call("write_query", json!({"db": "shop", "sql": "DELETE FROM u"}))
            .await;
        assert!(!failed(&second), "{}", text(&second));
        assert_eq!(kind(&first), "server", "tinydb's own error keeps its kind");

        let seen = harness.tinydb_saw().await;
        assert_eq!(
            seen.iter()
                .filter(|r| r.op == OP_LOGIN && r.client_proof.is_some())
                .count(),
            1,
            "one login exchange"
        );
    }

    // --- structured errors ------------------------------------------------

    /// The structured error is the same wording as the text: the kind is extra
    /// information, never a replacement for the message.
    fn error_message(result: &CallToolResult) -> String {
        result.structured_content.as_ref().unwrap()["error"]["message"]
            .as_str()
            .unwrap()
            .to_string()
    }

    #[tokio::test]
    async fn gates_confirmations_and_missing_tables_carry_their_kind() {
        let harness = Harness::new(read_only(), vec![]).await;
        let result = harness
            .call("write_query", json!({"db": "shop", "sql": "DELETE FROM t"}))
            .await;
        assert!(failed(&result));
        assert_eq!(kind(&result), "gated");
        assert_eq!(error_message(&result), text(&result));

        let harness = Harness::new(writable(), vec![]).await;
        let result = harness.call("create_database", json!({"db": "shop"})).await;
        assert_eq!(kind(&result), "gated");

        let harness = Harness::new(admin(), vec![]).await;
        let result = harness
            .call("drop_database", json!({"db": "shop", "confirm": false}))
            .await;
        assert_eq!(kind(&result), "confirm");
        assert!(text(&result).contains("confirm=true"), "{}", text(&result));

        let harness = Harness::new(admin_without_destruction(), vec![]).await;
        let result = harness
            .call(
                "delete_backup",
                json!({"db": "shop", "backup": "b1", "confirm": true}),
            )
            .await;
        assert_eq!(kind(&result), "gated");
    }

    #[tokio::test]
    async fn an_unknown_table_is_a_not_found_error() {
        let empty = |columns: &[&str]| {
            let mut r = Response::ok(0);
            r.columns = Some(columns.iter().map(|c| c.to_string()).collect());
            r.rows = Some(vec![]);
            r
        };
        let harness = Harness::new(
            writable(),
            vec![
                empty(&["cid", "name"]),
                empty(&["seq", "name"]),
                empty(&["id", "seq"]),
            ],
        )
        .await;
        let result = harness
            .call("describe_table", json!({"db": "shop", "table": "nope"}))
            .await;
        assert!(failed(&result));
        assert_eq!(kind(&result), "not_found");
    }

    #[tokio::test]
    async fn a_rejected_login_is_a_credentials_error() {
        let harness = Harness::rejecting_login(writable()).await;
        let result = harness.call("list_databases", json!({})).await;
        assert!(failed(&result));
        assert_eq!(kind(&result), "credentials");
        assert!(
            text(&result).contains("rejected these credentials"),
            "{}",
            text(&result)
        );
    }

    #[tokio::test]
    async fn a_connection_that_cannot_be_opened_is_a_transport_error() {
        let harness = Harness::without_tinydb(writable()).await;
        let result = harness.call("server_stats", json!({})).await;
        assert!(failed(&result));
        assert_eq!(kind(&result), "transport");
        // A failed connection is still reported in `server_status`, with the
        // role it does not have.
        let status = harness.call("server_status", json!({})).await;
        assert!(
            text(&status).contains("role: not connected yet"),
            "{}",
            text(&status)
        );
    }

    #[tokio::test]
    async fn a_server_refusal_keeps_the_server_wording_and_kind() {
        let harness = Harness::new(
            writable(),
            vec![Response::err(0, "forbidden: #users is admin-only")],
        )
        .await;
        let result = harness.call("list_tables", json!({"db": "#users"})).await;
        assert_eq!(kind(&result), "server");
        assert_eq!(text(&result), "forbidden: #users is admin-only");
        assert_eq!(error_message(&result), text(&result));
    }
}
