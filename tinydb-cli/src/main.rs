use std::io::{BufRead, Write as _};

use anyhow::Context;
use clap::{Args, Parser, Subcommand};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt};

/// tinydb command-line client.
///
/// Talks to a tinydb server over TLS (newline-delimited JSON protocol).
/// Credentials can be passed via flags or env vars (TINYDB_USER/TINYDB_PASS);
/// if the password is missing it is prompted on stdin without echo.
#[derive(Debug, Parser)]
#[command(name = "tinydb-cli", version, about = "tinydb command-line client")]
struct Cli {
    /// Server host (default 127.0.0.1).
    #[arg(long, default_value = "127.0.0.1", global = true)]
    host: String,

    /// Server port (default 4777).
    #[arg(long, default_value_t = 4777, global = true)]
    port: u16,

    /// Username (or env TINYDB_USER).
    #[arg(long, global = true, env = "TINYDB_USER")]
    user: Option<String>,

    /// Password (or env TINYDB_PASS). Prompted on stdin if missing.
    #[arg(long, global = true, env = "TINYDB_PASS")]
    password: Option<String>,

    /// Path to a PEM file with the server's self-signed cert to trust.
    /// If omitted and --insecure is not given, tries ~/.tinydb/certs/cert.pem.
    #[arg(long, global = true)]
    trust_cert: Option<String>,

    /// Skip server certificate verification (testing only).
    #[arg(long, global = true)]
    insecure: bool,

    /// Output raw JSON responses instead of tables.
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Run a readonly query: SELECT/WITH/EXPLAIN.
    Read(QueryArgs),
    /// Run a write query in its own transaction.
    Write(QueryArgs),
    /// Run several statements atomically (all-or-nothing, one transaction).
    Batch(BatchArgs),
    /// Show server counters and latency averages.
    Stats,
    /// Manage users (admin only; operates on the #users DB).
    Users(UsersArgs),
}

#[derive(Debug, Args)]
struct QueryArgs {
    /// Logical database name (e.g. shop, ~shared, #private, #users).
    #[arg(long)]
    db: String,

    /// SQL statement (single statement only). Reads from stdin if omitted.
    #[arg(long)]
    sql: Option<String>,

    /// Bind one `?` placeholder to a JSON value. Repeat for multiple params.
    #[arg(long = "param", value_name = "JSON")]
    params: Vec<String>,
}

#[derive(Debug, Args)]
struct BatchArgs {
    /// Logical database name.
    #[arg(long)]
    db: String,

    /// Statement to run inside the shared transaction. Repeat for each
    /// statement (max 10,000). Reads one statement per line from stdin if
    /// omitted.
    #[arg(long = "sql")]
    sqls: Vec<String>,

    /// Bind one `?` placeholder (applies to every statement).
    #[arg(long = "param", value_name = "JSON")]
    params: Vec<String>,
}

#[derive(Debug, Args)]
struct UsersArgs {
    #[command(subcommand)]
    command: UsersCommand,
}

#[derive(Debug, Subcommand)]
enum UsersCommand {
    /// List users (username + role).
    List,
    /// Create a user. Password via --password, env TINYDB_NEW_PASS, or prompt.
    Add(AddUserArgs),
    /// Remove a user.
    Remove { username: String },
}

#[derive(Debug, Args)]
struct AddUserArgs {
    username: String,
    /// Standard or Admin.
    #[arg(long, default_value = "Standard")]
    role: String,
    /// New user's password (or env TINYDB_NEW_PASS, else prompt).
    #[arg(long, env = "TINYDB_NEW_PASS")]
    new_password: Option<String>,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    let user = cli.user.clone().unwrap_or_else(|| {
        eprint!("user: ");
        std::io::stderr().flush().ok();
        read_line_trimmed()
    });
    let password = cli.password.clone().unwrap_or_else(prompt_password);

    let mut client = Client::connect(&cli).await?;
    let role = client
        .login(&user, &password)
        .await
        .context("login failed")?;
    if !cli.json {
        eprintln!("logged in as {user} ({role})");
    }

    let as_json = cli.json;
    let command = cli.command;
    let result = execute(&mut client, command, as_json).await;
    // Best-effort TLS close_notify so the server sees a clean disconnect
    // instead of "peer closed connection without sending TLS close_notify".
    if let Err(e) = client.close().await {
        eprintln!("warning: clean shutdown failed: {e:#}");
    }
    result
}

async fn execute(client: &mut Client, command: Command, as_json: bool) -> anyhow::Result<()> {
    match command {
        Command::Read(q) => {
            let sql = sql_or_stdin(q.sql)?;
            let params = parse_params(&q.params)?;
            let resp = client.query("read", &q.db, &sql, &params).await?;
            print_read(&resp, as_json)?;
        }
        Command::Write(q) => {
            let sql = sql_or_stdin(q.sql)?;
            let params = parse_params(&q.params)?;
            let resp = client.query("write", &q.db, &sql, &params).await?;
            print_write(&resp, as_json)?;
        }
        Command::Batch(b) => {
            let sqls = sqls_or_stdin(b.sqls)?;
            let params = parse_params(&b.params)?;
            let resp = client.batch(&b.db, &sqls, &params).await?;
            print_write(&resp, as_json)?;
            if !as_json {
                println!("{} statement(s) committed", sqls.len());
            }
        }
        Command::Stats => {
            let resp = client.send(json!({"op": "stats"})).await?;
            check_ok(&resp)?;
            if as_json {
                println!("{}", serde_json::to_string_pretty(&resp)?);
            } else {
                print_stats(&resp["stats"])?;
            }
        }
        Command::Users(u) => match u.command {
            UsersCommand::List => {
                let resp = client
                    .query(
                        "read",
                        "#users",
                        "SELECT username, role FROM users ORDER BY username",
                        &[],
                    )
                    .await?;
                print_read(&resp, as_json)?;
            }
            UsersCommand::Add(a) => {
                if a.role != "Standard" && a.role != "Admin" {
                    anyhow::bail!("role must be Standard or Admin");
                }
                let new_pw = a.new_password.unwrap_or_else(|| {
                    prompt_password_confirm(&format!("new password for {}: ", a.username))
                });
                // Bound params: usernames/passwords never reach SQL text.
                let resp = client
                    .query(
                        "write",
                        "#users",
                        "INSERT INTO users(username, password_hash, role) \
                         VALUES(?1, hash_password(?2), ?3)",
                        &[json!(a.username), json!(new_pw), json!(a.role)],
                    )
                    .await?;
                print_write(&resp, as_json)?;
                if !as_json {
                    println!("user '{}' created with role {}", a.username, a.role);
                }
            }
            UsersCommand::Remove { username } => {
                let resp = client
                    .query(
                        "write",
                        "#users",
                        "DELETE FROM users WHERE username = ?1",
                        &[json!(username)],
                    )
                    .await?;
                check_ok(&resp)?;
                if as_json {
                    println!("{}", serde_json::to_string_pretty(&resp)?);
                } else if resp["rows_affected"].as_u64().unwrap_or(0) == 0 {
                    println!("no such user '{username}'");
                } else {
                    println!("user '{username}' removed");
                }
            }
        },
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Client: one TLS connection, login once, newline-delimited JSON RPC.
// ---------------------------------------------------------------------------

type TlsReader = tokio::io::Lines<
    tokio::io::BufReader<tokio::io::ReadHalf<tokio_rustls::client::TlsStream<tokio::net::TcpStream>>>,
>;
type TlsWriter = tokio::io::WriteHalf<tokio_rustls::client::TlsStream<tokio::net::TcpStream>>;

struct Client {
    reader: TlsReader,
    writer: TlsWriter,
    next_id: u64,
}

impl Client {
    async fn connect(cli: &Cli) -> anyhow::Result<Self> {
        let tls_config = build_tls_config(cli).context("TLS setup")?;
        let connector =
            tokio_rustls::TlsConnector::from(std::sync::Arc::new(tls_config));
        let stream = tokio::net::TcpStream::connect((cli.host.as_str(), cli.port))
            .await
            .with_context(|| format!("connect to {}:{}", cli.host, cli.port))?;
        let server_name = cli
            .host
            .clone()
            .try_into()
            .map_err(|_| anyhow::anyhow!("invalid host name"))?;
        let tls = connector
            .connect(server_name, stream)
            .await
            .context("TLS handshake")?;
        let (reader, writer) = tokio::io::split(tls);
        Ok(Self {
            reader: tokio::io::BufReader::new(reader).lines(),
            writer,
            next_id: 1,
        })
    }

    async fn login(&mut self, user: &str, password: &str) -> anyhow::Result<String> {
        let resp = self
            .send(json!({"op": "login", "username": user, "password": password}))
            .await?;
        check_ok(&resp)?;
        resp["role"]
            .as_str()
            .map(|s| s.to_string())
            .ok_or_else(|| anyhow::anyhow!("login response missing role"))
    }

    /// Send one request, assigning the correlation id here so callers never
    /// hand-manage it.
    async fn send(&mut self, mut req: Value) -> anyhow::Result<Value> {
        let id = self.alloc_id();
        req["id"] = json!(id);
        self.roundtrip(id, &req).await
    }

    /// read/write with bound `?` params (never string interpolation).
    async fn query(
        &mut self,
        op: &str,
        db: &str,
        sql: &str,
        params: &[Value],
    ) -> anyhow::Result<Value> {
        let mut req = json!({"op": op, "db": db, "sql": sql});
        if !params.is_empty() {
            req["params"] = json!(params);
        }
        self.send(req).await
    }

    /// Atomic multi-statement write. `params` bind to every statement.
    async fn batch(
        &mut self,
        db: &str,
        sqls: &[String],
        params: &[Value],
    ) -> anyhow::Result<Value> {
        let mut req = json!({"op": "write_batch", "db": db, "sqls": sqls});
        if !params.is_empty() {
            req["params"] = json!(params);
        }
        self.send(req).await
    }

    /// Send TLS `close_notify` and close the socket, so the server records a
    /// clean shutdown rather than an unexpected EOF.
    async fn close(&mut self) -> anyhow::Result<()> {
        self.writer.shutdown().await?;
        Ok(())
    }

    fn alloc_id(&mut self) -> u64 {
        let id = self.next_id;
        self.next_id += 1;
        id
    }

    async fn roundtrip(&mut self, id: u64, req: &Value) -> anyhow::Result<Value> {
        let mut line = serde_json::to_string(req)?;
        line.push('\n');
        self.writer.write_all(line.as_bytes()).await?;
        let line = self
            .reader
            .next_line()
            .await?
            .ok_or_else(|| anyhow::anyhow!("server closed connection"))?;
        let resp: Value = serde_json::from_str(&line).context("invalid server response")?;
        if resp["id"].as_u64() != Some(id) {
            anyhow::bail!("response id mismatch (want {id})");
        }
        Ok(resp)
    }
}

fn check_ok(resp: &Value) -> anyhow::Result<()> {
    if resp["ok"].as_bool() == Some(true) {
        return Ok(());
    }
    let err = resp["error"].as_str().unwrap_or("unknown error");
    anyhow::bail!("{err}")
}

fn build_tls_config(cli: &Cli) -> anyhow::Result<rustls::ClientConfig> {
    if cli.insecure {
        return danger_no_verify();
    }
    let cert_path = match &cli.trust_cert {
        Some(p) => Some(p.clone()),
        None => default_cert_path(),
    };
    match cert_path {
        Some(p) if std::path::Path::new(&p).exists() => {
            let pem = std::fs::read(&p).with_context(|| format!("read {p}"))?;
            let certs: Vec<_> = rustls_pemfile::certs(&mut pem.as_slice())
                .collect::<Result<_, _>>()
                .context("parse trusted cert")?;
            if certs.is_empty() {
                anyhow::bail!("no certificates in {p}");
            }
            let mut roots = rustls::RootCertStore::empty();
            for c in certs {
                roots.add(c)?;
            }
            Ok(rustls::ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth())
        }
        _ => {
            if cli.trust_cert.is_some() {
                anyhow::bail!("trusted cert file not found");
            }
            anyhow::bail!(
                "no trusted cert: pass --trust-cert PATH (server ~/.tinydb/certs/cert.pem) or --insecure for testing"
            )
        }
    }
}

fn default_cert_path() -> Option<String> {
    dirs::home_dir().map(|h| {
        h.join(".tinydb").join("certs").join("cert.pem").display().to_string()
    })
}

fn danger_no_verify() -> anyhow::Result<rustls::ClientConfig> {
    #[derive(Debug)]
    struct NoVerify;
    impl rustls::client::danger::ServerCertVerifier for NoVerify {
        fn verify_server_cert(
            &self,
            _end_entity: &rustls_pki_types::CertificateDer<'_>,
            _intermediates: &[rustls_pki_types::CertificateDer<'_>],
            _server_name: &rustls_pki_types::ServerName<'_>,
            _ocsp_response: &[u8],
            _now: rustls_pki_types::UnixTime,
        ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        }
        fn verify_tls12_signature(
            &self,
            _message: &[u8],
            _cert: &rustls_pki_types::CertificateDer<'_>,
            _dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }
        fn verify_tls13_signature(
            &self,
            _message: &[u8],
            _cert: &rustls_pki_types::CertificateDer<'_>,
            _dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }
        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            rustls::crypto::aws_lc_rs::default_provider()
                .signature_verification_algorithms
                .supported_schemes()
        }
    }
    Ok(rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(std::sync::Arc::new(NoVerify))
        .with_no_client_auth())
}

// ---------------------------------------------------------------------------
// Output + input helpers
// ---------------------------------------------------------------------------

fn print_read(resp: &Value, as_json: bool) -> anyhow::Result<()> {
    check_ok(resp)?;
    if as_json {
        println!("{}", serde_json::to_string_pretty(resp)?);
        return Ok(());
    }
    let cols: Vec<String> = resp["columns"]
        .as_array()
        .map(|a| a.iter().map(|v| v.as_str().unwrap_or("?").to_string()).collect())
        .unwrap_or_default();
    let rows = resp["rows"].as_array().cloned().unwrap_or_default();
    if cols.is_empty() {
        println!("(no columns)");
        return Ok(());
    }
    let cells: Vec<Vec<String>> = rows
        .iter()
        .map(|r| {
            r.as_array()
                .map(|a| a.iter().map(cell_text).collect())
                .unwrap_or_default()
        })
        .collect();
    let mut widths: Vec<usize> = cols.iter().map(|c| c.len()).collect();
    for row in &cells {
        for (i, c) in row.iter().enumerate() {
            if i < widths.len() {
                widths[i] = widths[i].max(c.len().min(60));
            }
        }
    }
    let header: Vec<String> = cols
        .iter()
        .enumerate()
        .map(|(i, c)| format!("{:<w$}", truncate(c, 60), w = widths[i]))
        .collect();
    println!("{}", header.join(" | "));
    let sep: Vec<String> = widths.iter().map(|w| "-".repeat(*w)).collect();
    println!("{}", sep.join("-+-"));
    for row in &cells {
        let line: Vec<String> = row
            .iter()
            .enumerate()
            .map(|(i, c)| format!("{:<w$}", truncate(c, 60), w = widths.get(i).copied().unwrap_or(0)))
            .collect();
        println!("{}", line.join(" | "));
    }
    let n = resp["row_count"].as_u64().unwrap_or(cells.len() as u64);
    println!("({n} row{})", if n == 1 { "" } else { "s" });
    Ok(())
}

fn print_write(resp: &Value, as_json: bool) -> anyhow::Result<()> {
    check_ok(resp)?;
    if as_json {
        println!("{}", serde_json::to_string_pretty(resp)?);
        return Ok(());
    }
    let affected = resp["rows_affected"].as_u64().unwrap_or(0);
    let rowid = resp
        .get("last_insert_rowid")
        .and_then(|v| v.as_i64())
        .unwrap_or(0);
    println!("OK (rows_affected={affected}, last_insert_rowid={rowid})");
    Ok(())
}

fn cell_text(v: &Value) -> String {
    match v {
        Value::Null => "NULL".to_string(),
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        Value::Bool(b) => b.to_string(),
        other => other.to_string(),
    }
}

fn truncate(s: &str, max: usize) -> String {
    if s.len() <= max {
        s.to_string()
    } else {
        format!("{}…", &s[..max.saturating_sub(1)])
    }
}

fn sql_or_stdin(sql: Option<String>) -> anyhow::Result<String> {
    match sql {
        Some(s) => Ok(s),
        None => {
            let stdin = std::io::stdin();
            let mut buf = String::new();
            for line in stdin.lock().lines() {
                buf.push_str(&line?);
                buf.push('\n');
            }
            let s = buf.trim().to_string();
            if s.is_empty() {
                anyhow::bail!("no SQL given (pass --sql or pipe via stdin)");
            }
            Ok(s)
        }
    }
}

/// Parse `--param` values as JSON: `--param 42`, `--param '"text"'`,
/// `--param null`. Values are sent as bound params, never spliced into SQL.
fn parse_params(raw: &[String]) -> anyhow::Result<Vec<Value>> {
    raw.iter()
        .map(|s| {
            serde_json::from_str(s)
                .with_context(|| format!("--param is not valid JSON: {s} (quote strings: '\"abc\"')"))
        })
        .collect()
}

/// `write_batch` statements: `--sql` per statement, else one per stdin line.
fn sqls_or_stdin(sqls: Vec<String>) -> anyhow::Result<Vec<String>> {
    if !sqls.is_empty() {
        return Ok(sqls);
    }
    let stdin = std::io::stdin();
    let mut out = Vec::new();
    for line in stdin.lock().lines() {
        let line = line?.trim().to_string();
        if !line.is_empty() {
            out.push(line);
        }
    }
    if out.is_empty() {
        anyhow::bail!("no statements given (pass --sql or pipe one per line via stdin)");
    }
    Ok(out)
}

fn print_stats(s: &Value) -> anyhow::Result<()> {
    let int = |p: &[&str]| -> String {
        let mut v = s;
        for k in p {
            v = &v[*k];
        }
        v.as_u64().map(|n| n.to_string()).unwrap_or_else(|| "-".into())
    };
    let avg = |p: &[&str]| -> String {
        let mut v = s;
        for k in p {
            v = &v[*k];
        }
        v.as_f64().map(|f| format!("{f:.1}ms")).unwrap_or_else(|| "-".into())
    };
    println!("{:<8} {:>8} {:>7} {:>6} {:>9}", "op", "total", "errors", "slow", "avg");
    for path in ["reads", "writes", "batches"] {
        println!(
            "{:<8} {:>8} {:>7} {:>6} {:>9}",
            path,
            int(&[path, "total"]),
            int(&[path, "errors"]),
            int(&[path, "slow"]),
            avg(&[path, "avg_ms"]),
        );
    }
    println!("batches: {} statements committed", int(&["batches", "statements"]));
    println!(
        "read_pool: {} hits, {} misses",
        int(&["read_pool", "hits"]),
        int(&["read_pool", "misses"])
    );
    Ok(())
}

fn read_line_trimmed() -> String {
    let mut s = String::new();
    std::io::stdin().read_line(&mut s).ok();
    s.trim().to_string()
}

fn prompt_password() -> String {
    eprint!("password: ");
    std::io::stderr().flush().ok();
    read_line_trimmed()
}

fn prompt_password_confirm(prompt: &str) -> String {
    eprint!("{prompt}");
    std::io::stderr().flush().ok();
    read_line_trimmed()
}
