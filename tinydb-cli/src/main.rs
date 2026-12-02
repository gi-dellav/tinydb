use std::io::{BufRead, IsTerminal, Write as _};

use anyhow::Context;
use clap::{Args, Parser, Subcommand};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt};
use tokio_rustls::TlsConnector;

mod pinned;
mod store;

use pinned::PinnedCert;
use store::{DEFAULT_PORT, Profile, Store};

/// tinydb command-line client.
///
/// Talks to a tinydb server over TLS (newline-delimited JSON protocol).
///
/// A server is saved once with `tinydb-cli server add NAME --host HOST:PORT`:
/// that pins the server certificate and stores the credentials in the OS
/// keyring. Later runs need neither a certificate flag nor a password.
#[derive(Debug, Parser)]
#[command(name = "tinydb-cli", version, about = "tinydb command-line client")]
struct Cli {
    /// Saved server to connect to (or env TINYDB_SERVER). Defaults to the
    /// server marked with `server default`, else to host:port.
    #[arg(long, global = true, env = "TINYDB_SERVER")]
    server: Option<String>,

    /// Server host, or host:port (overrides the saved server's host).
    #[arg(long, global = true)]
    host: Option<String>,

    /// Server port (overrides the saved server's port).
    #[arg(long, global = true)]
    port: Option<u16>,

    /// Username (or env TINYDB_USER; else the saved one, else prompted).
    #[arg(long, global = true, env = "TINYDB_USER")]
    user: Option<String>,

    /// Password (or env TINYDB_PASS; else the saved one, else prompted).
    #[arg(long, global = true, env = "TINYDB_PASS")]
    password: Option<String>,

    /// Pin the certificate in this PEM file (overrides the saved pin).
    #[arg(long, global = true)]
    trust_cert: Option<String>,

    /// Fetch and pin the certificate the server presents (trust on first
    /// use). Only needed the first time; combine with --fingerprint to
    /// compare it out-of-band.
    #[arg(long, global = true)]
    fetch_cert: bool,

    /// Expected certificate fingerprint for --fetch-cert, e.g. the
    /// `sha256:...` line the server prints at startup.
    #[arg(long, global = true)]
    fingerprint: Option<String>,

    /// Skip certificate verification (testing only; nothing is saved).
    #[arg(long, global = true)]
    insecure: bool,

    /// Do not save host/certificate/credentials of this connection.
    #[arg(long, global = true)]
    no_save: bool,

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
    /// Manage databases (admin only): list, create, drop.
    Db(DbArgs),
    /// Manage saved servers (pinned certificate + credentials).
    Server(ServerArgs),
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
    /// Create a user. Password via --new-password, env TINYDB_NEW_PASS, or prompt.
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

#[derive(Debug, Args)]
struct DbArgs {
    #[command(subcommand)]
    command: DbCommand,
}

#[derive(Debug, Subcommand)]
enum DbCommand {
    /// List databases on the server.
    List,
    /// Create an empty database.
    Create { database: String },
    /// Delete a database and all its data (irreversible).
    Drop {
        database: String,
        /// Do not ask for confirmation (for scripts).
        #[arg(long)]
        yes: bool,
    },
}

#[derive(Debug, Args)]
struct ServerArgs {
    #[command(subcommand)]
    command: ServerCommand,
}

#[derive(Debug, Subcommand)]
enum ServerCommand {
    /// Add or update a server: pin its certificate and save the credentials.
    Add(AddServerArgs),
    /// List saved servers.
    List,
    /// Show one saved server (the password is never printed).
    Show { name: String },
    /// Forget a server: pinned certificate and credentials are deleted.
    Remove { name: String },
    /// Make NAME the server used when --server is not given.
    Default { name: String },
}

#[derive(Debug, Args)]
struct AddServerArgs {
    name: String,
    /// host[:port] (defaults to the saved host, else 127.0.0.1).
    #[arg(long)]
    host: Option<String>,
    /// Server port (defaults to the saved port, else 4777).
    #[arg(long)]
    port: Option<u16>,
    /// Username (or env TINYDB_USER; else the saved one, else prompted).
    #[arg(long, env = "TINYDB_USER")]
    user: Option<String>,
    /// Password (or env TINYDB_PASS; else the saved one, else prompted).
    #[arg(long, env = "TINYDB_PASS")]
    password: Option<String>,
    /// Pin this PEM file instead of fetching the certificate from the server.
    #[arg(long)]
    cert: Option<String>,
    /// Expected fingerprint of the fetched certificate (out-of-band check).
    #[arg(long)]
    fingerprint: Option<String>,
    /// Do not verify the certificate at all (testing only; nothing is pinned).
    #[arg(long)]
    insecure: bool,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    let store = Store::open();

    if let Command::Server(args) = &cli.command {
        return handle_server(&store, args).await;
    }

    let target = resolve(&cli, &store).await?;
    let name = target.profile_name.clone();
    let mut client = Client::connect(&target.host, target.port, target.tls).await?;
    let role = client
        .login(&target.user, &target.password)
        .await
        .context("login failed")?;
    if !cli.json {
        if target.password_from_store {
            eprintln!("using saved credentials for '{name}'");
        }
        eprintln!("logged in as {} ({role})", target.user);
        eprintln!();
    }

    // Remember host, pinned cert, user and password for the next run.
    if !cli.no_save && !cli.insecure && store.get(&name)? != Some(target.profile.clone()) {
        store.put(&name, &target.profile)?;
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

// ---------------------------------------------------------------------------
// Target resolution: saved server + flags -> concrete connection.
// ---------------------------------------------------------------------------

struct Target {
    /// Key the profile is saved under (a name, or "host:port" when ad-hoc).
    profile_name: String,
    host: String,
    port: u16,
    user: String,
    password: String,
    /// The password came from the store, not from a flag or a prompt.
    password_from_store: bool,
    profile: Profile,
    tls: rustls::ClientConfig,
}

async fn resolve(cli: &Cli, store: &Store) -> anyhow::Result<Target> {
    let (flag_host, flag_port) = match cli.host.as_deref() {
        Some(h) => split_host_port(h),
        None => (None, None),
    };
    let flag_or_cli_port = cli.port.or(flag_port);

    // Which saved profile are we talking about?
    let (profile_name, saved) = match &cli.server {
        Some(name) => match store.get(name)? {
            Some(p) => (name.clone(), Some(p)),
            None => anyhow::bail!(
                "unknown server '{name}' (see `tinydb-cli server list`; add it with \
                 `tinydb-cli server add {name} --host HOST[:PORT]`)"
            ),
        },
        None => {
            // A --host flag identifies a server by host:port (which is what
            // ad-hoc connections are saved as).
            let by_host = match (&flag_host, flag_or_cli_port) {
                (Some(h), p) => store.get(&format!("{}:{}", h, p.unwrap_or(DEFAULT_PORT)))?,
                _ => None,
            };
            match by_host {
                Some(p) => (logical_name(&flag_host, flag_or_cli_port), Some(p)),
                None if cli.host.is_some() => (logical_name(&flag_host, flag_or_cli_port), None),
                None => match store.default_server()? {
                    Some(d) => (d.clone(), store.get(&d)?),
                    None => (logical_name(&flag_host, flag_or_cli_port), None),
                },
            }
        }
    };

    let host = flag_host
        .or_else(|| saved.as_ref().map(|p| p.host.clone()))
        .unwrap_or_else(|| "127.0.0.1".to_string());
    let port = flag_or_cli_port
        .or_else(|| saved.as_ref().map(|p| p.port))
        .unwrap_or(DEFAULT_PORT);

    // Certificate: --insecure > --trust-cert > saved pin > explicit fetch >
    // the local server's cert.pem (convenience for 127.0.0.1).
    let want_fetch = cli.fetch_cert || cli.fingerprint.is_some();
    let cert_pem = if cli.insecure {
        None
    } else if let Some(path) = &cli.trust_cert {
        Some(read_pem_file(path)?)
    } else if let Some(pem) = saved.as_ref().and_then(|p| p.cert_pem.clone()) {
        Some(pem)
    } else if want_fetch {
        let der = fetch_cert(&host, port).await?;
        let fingerprint = pinned::fingerprint(&der);
        check_fingerprint(cli.fingerprint.as_deref(), &fingerprint)?;
        eprintln!("pinned {fingerprint} for {host}:{port}");
        Some(der_to_pem(&der))
    } else if let Some(path) = default_cert_path().filter(|p| p.exists()) {
        Some(read_pem_file(&path.to_string_lossy())?)
    } else {
        anyhow::bail!(
            "no pinned certificate for {host}:{port}\n  \
             first run: add --fetch-cert (optionally with --fingerprint sha256:...), \
             or run `tinydb-cli server add NAME --host {host}:{port}`"
        )
    };
    let tls = tls_config(cert_pem.as_deref(), cli.insecure)?;

    let user = cli
        .user
        .clone()
        .or_else(|| saved.as_ref().and_then(|p| p.user.clone()))
        .unwrap_or_else(|| prompt_line(&format!("\nUsername for {host}:{port}: ")));
    let saved_password = saved.as_ref().and_then(|p| p.password.clone());
    let password_from_store = cli.password.is_none() && saved_password.is_some();
    let password = cli
        .password
        .clone()
        .or(saved_password)
        .unwrap_or_else(|| prompt_password(&format!("Password for {user}@{host}:{port}: ")));

    let profile = Profile {
        host: host.clone(),
        port,
        user: Some(user.clone()),
        password: Some(password.clone()),
        cert_pem,
    };

    Ok(Target {
        profile_name,
        host,
        port,
        user,
        password,
        password_from_store,
        profile,
        tls,
    })
}

/// Profile key used for connections that were not given a name.
fn logical_name(host: &Option<String>, port: Option<u16>) -> String {
    format!(
        "{}:{}",
        host.clone().unwrap_or_else(|| "127.0.0.1".to_string()),
        port.unwrap_or(DEFAULT_PORT)
    )
}

/// `db.lan:4777` -> (Some("db.lan"), Some(4777)); a tail that is not a port
/// stays part of the name.
fn split_host_port(s: &str) -> (Option<String>, Option<u16>) {
    match s.rsplit_once(':') {
        Some((host, port)) if !host.is_empty() && !host.contains(':') => match port.parse::<u16>()
        {
            Ok(p) => (Some(host.to_string()), Some(p)),
            Err(_) => (Some(s.to_string()), None),
        },
        _ => (Some(s.to_string()), None),
    }
}

fn tls_config(cert_pem: Option<&str>, insecure: bool) -> anyhow::Result<rustls::ClientConfig> {
    if insecure {
        eprintln!("warning: --insecure skips certificate verification; testing only");
        return Ok(pinned::insecure_config());
    }
    let pem = cert_pem.ok_or_else(|| anyhow::anyhow!("no pinned certificate"))?;
    Ok(PinnedCert::from_bytes(pem.as_bytes())?.client_config())
}

fn default_cert_path() -> Option<std::path::PathBuf> {
    let root = match std::env::var("TINYDB_ROOT") {
        Ok(r) => std::path::PathBuf::from(r),
        Err(_) => dirs::home_dir()?.join(".tinydb"),
    };
    Some(root.join("certs").join("cert.pem"))
}

fn read_pem_file(path: &str) -> anyhow::Result<String> {
    let text = std::fs::read_to_string(path).with_context(|| format!("read {path}"))?;
    if !text.contains("BEGIN CERTIFICATE") {
        anyhow::bail!("{path} does not contain a PEM certificate");
    }
    Ok(text)
}

/// Compare an out-of-band fingerprint with the fetched one. Accepts
/// `sha256:<hex>` as well as bare (colon-separated) hex.
fn check_fingerprint(expected: Option<&str>, actual: &str) -> anyhow::Result<()> {
    let Some(expected) = expected else {
        return Ok(());
    };
    let want = expected
        .trim()
        .strip_prefix("sha256:")
        .unwrap_or(expected.trim())
        .replace(':', "")
        .to_ascii_lowercase();
    let got = actual.trim_start_matches("sha256:");
    if want != got {
        anyhow::bail!("fingerprint mismatch: expected {expected}, server presented {actual}");
    }
    Ok(())
}

/// Connect without verification and return the certificate the server
/// presents (DER). Used to pin a server on first contact.
async fn fetch_cert(host: &str, port: u16) -> anyhow::Result<Vec<u8>> {
    let connector = TlsConnector::from(std::sync::Arc::new(pinned::insecure_config()));
    let tcp = tokio::net::TcpStream::connect((host, port))
        .await
        .with_context(|| format!("connect to {host}:{port}"))?;
    let server_name = host
        .to_string()
        .try_into()
        .map_err(|_| anyhow::anyhow!("invalid host name '{host}'"))?;
    let tls = connector
        .connect(server_name, tcp)
        .await
        .context("TLS handshake")?;
    let (_, conn) = tls.get_ref();
    let cert = conn
        .peer_certificates()
        .and_then(|certs| certs.first())
        .ok_or_else(|| anyhow::anyhow!("server presented no certificate"))?;
    Ok(cert.as_ref().to_vec())
}

fn der_to_pem(der: &[u8]) -> String {
    use base64::Engine;
    let b64 = base64::engine::general_purpose::STANDARD.encode(der);
    let mut out = String::from("-----BEGIN CERTIFICATE-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap_or_default());
        out.push('\n');
    }
    out.push_str("-----END CERTIFICATE-----\n");
    out
}

// ---------------------------------------------------------------------------
// `server` subcommand
// ---------------------------------------------------------------------------

async fn handle_server(store: &Store, args: &ServerArgs) -> anyhow::Result<()> {
    match &args.command {
        ServerCommand::Add(a) => add_server(store, a).await,
        ServerCommand::List => {
            let names = store.names()?;
            let default = store.default_server()?;
            if names.is_empty() {
                println!(
                    "no servers saved\n  add one: tinydb-cli server add NAME --host HOST[:PORT]"
                );
                return Ok(());
            }
            println!(
                "{:<1} {:<20} {:<28} {:>6} {:<12} {:<24} PASSWORD",
                "", "NAME", "HOST", "PORT", "USER", "CERT"
            );
            for name in names {
                let Some(p) = store.get(&name)? else { continue };
                let mark = if default.as_deref() == Some(name.as_str()) {
                    "*"
                } else {
                    ""
                };
                let cert = match p.cert_pem.as_deref() {
                    Some(pem) => match PinnedCert::from_bytes(pem.as_bytes()) {
                        Ok(pin) => short_fingerprint(pin.fingerprint()),
                        Err(_) => "(invalid)".to_string(),
                    },
                    None => "(none)".to_string(),
                };
                println!(
                    "{:<1} {:<20} {:<28} {:>6} {:<12} {:<24} {}",
                    mark,
                    name,
                    p.host,
                    p.port,
                    p.user.unwrap_or_else(|| "-".into()),
                    cert,
                    if p.password.is_some() { "saved" } else { "-" }
                );
            }
            eprintln!("\ncredentials stored in: {}", store.backend_name());
            Ok(())
        }
        ServerCommand::Show { name } => {
            let Some(p) = store.get(name)? else {
                anyhow::bail!("no saved server '{name}'");
            };
            println!("name:     {name}");
            println!("host:     {}:{}", p.host, p.port);
            println!("user:     {}", p.user.as_deref().unwrap_or("(not saved)"));
            println!(
                "password: {}",
                if p.password.is_some() {
                    "(saved)"
                } else {
                    "(not saved)"
                }
            );
            match p.cert_pem.as_deref() {
                Some(pem) => {
                    let pin = PinnedCert::from_bytes(pem.as_bytes())?;
                    println!("cert:     {}", pin.fingerprint());
                }
                None => println!("cert:     (none, use --fetch-cert)"),
            }
            println!(
                "default:  {}",
                if store.default_server()?.as_deref() == Some(name) {
                    "yes"
                } else {
                    "no"
                }
            );
            println!("stored:   {}", store.backend_name());
            Ok(())
        }
        ServerCommand::Remove { name } => {
            if store.get(name)?.is_none() {
                anyhow::bail!("no saved server '{name}'");
            }
            store.remove(name)?;
            println!("removed '{name}'");
            Ok(())
        }
        ServerCommand::Default { name } => {
            if store.get(name)?.is_none() {
                anyhow::bail!("no saved server '{name}'");
            }
            store.set_default(Some(name))?;
            println!("default server is now '{name}'");
            Ok(())
        }
    }
}

async fn add_server(store: &Store, a: &AddServerArgs) -> anyhow::Result<()> {
    let name = a.name.clone();
    let existing = store.get(&name)?;
    let (flag_host, flag_port) = match a.host.as_deref() {
        Some(h) => split_host_port(h),
        None => (None, None),
    };
    let host = flag_host
        .or_else(|| existing.as_ref().map(|p| p.host.clone()))
        .unwrap_or_else(|| "127.0.0.1".to_string());
    let port = a
        .port
        .or(flag_port)
        .or_else(|| existing.as_ref().map(|p| p.port))
        .unwrap_or(DEFAULT_PORT);

    let user = a
        .user
        .clone()
        .or_else(|| existing.as_ref().and_then(|p| p.user.clone()))
        .unwrap_or_else(|| prompt_line(&format!("\nUsername for {host}:{port}: ")));
    let password = a
        .password
        .clone()
        .or_else(|| existing.as_ref().and_then(|p| p.password.clone()))
        .unwrap_or_else(|| prompt_password(&format!("Password for {user}@{host}:{port}: ")));

    let cert_pem = if a.insecure {
        eprintln!("warning: --insecure: no certificate pinned for '{name}'");
        None
    } else if let Some(path) = &a.cert {
        Some(read_pem_file(path)?)
    } else {
        let der = fetch_cert(&host, port)
            .await
            .with_context(|| format!("fetch certificate from {host}:{port}"))?;
        let fingerprint = pinned::fingerprint(&der);
        check_fingerprint(a.fingerprint.as_deref(), &fingerprint)?;
        println!("pinned {fingerprint} from {host}:{port}");
        Some(der_to_pem(&der))
    };

    // Verify the credentials before saving anything, so a typo cannot leave a
    // broken profile behind.
    let tls = tls_config(cert_pem.as_deref(), a.insecure)?;
    let mut client = Client::connect(&host, port, tls).await?;
    let role = client
        .login(&user, &password)
        .await
        .context("login failed; nothing saved")?;
    let _ = client.close().await;

    store.put(
        &name,
        &Profile {
            host: host.clone(),
            port,
            user: Some(user.clone()),
            password: Some(password),
            cert_pem,
        },
    )?;
    let is_default = match store.default_server()? {
        Some(_) => false,
        None => {
            store.set_default(Some(&name))?;
            true
        }
    };
    println!(
        "saved server '{name}' -> {host}:{port} as {user} ({role}){}",
        if is_default { " [default]" } else { "" }
    );
    Ok(())
}

fn short_fingerprint(fingerprint: &str) -> String {
    let hex = fingerprint.trim_start_matches("sha256:");
    format!("sha256:{}…", &hex[..16.min(hex.len())])
}

// ---------------------------------------------------------------------------
// Command execution
// ---------------------------------------------------------------------------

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
        // Handled before connecting.
        Command::Server(_) => {}
        Command::Stats => {
            let resp = client.send(json!({"op": "stats"})).await?;
            check_ok(&resp)?;
            if as_json {
                println!("{}", serde_json::to_string_pretty(&resp)?);
            } else {
                print_stats(&resp["stats"])?;
            }
        }
        Command::Db(d) => match d.command {
            DbCommand::List => {
                let resp = client.send(json!({"op": "db_list"})).await?;
                check_ok(&resp)?;
                if as_json {
                    println!("{}", serde_json::to_string_pretty(&resp)?);
                } else {
                    for name in resp["databases"].as_array().cloned().unwrap_or_default() {
                        println!("{}", name.as_str().unwrap_or("?"));
                    }
                }
            }
            DbCommand::Create { database } => {
                let resp = client
                    .send(json!({"op": "db_create", "db": database}))
                    .await?;
                check_ok(&resp)?;
                if as_json {
                    println!("{}", serde_json::to_string_pretty(&resp)?);
                } else {
                    println!("database '{database}' created");
                }
            }
            DbCommand::Drop { database, yes } => {
                if !yes && !confirm_drop(&database) {
                    anyhow::bail!(
                        "aborted: '{database}' not dropped \
                         (pass --yes to drop without confirmation)"
                    );
                }
                let resp = client
                    .send(json!({"op": "db_drop", "db": database}))
                    .await?;
                check_ok(&resp)?;
                if as_json {
                    println!("{}", serde_json::to_string_pretty(&resp)?);
                } else {
                    println!("database '{database}' dropped");
                }
            }
        },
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
                    prompt_password(&format!("new password for {}: ", a.username))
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
    async fn connect(host: &str, port: u16, tls: rustls::ClientConfig) -> anyhow::Result<Self> {
        let connector = TlsConnector::from(std::sync::Arc::new(tls));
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

/// Destructive operations ask the user to retype the name. With no terminal
/// (script, pipe) this refuses rather than deleting on a guess.
fn confirm_drop(name: &str) -> bool {
    if !std::io::stdin().is_terminal() {
        return false;
    }
    prompt_line(&format!("type '{name}' to confirm irreversible deletion: ")) == name
}

/// Prompt for a non-secret value on stderr, then read one line from stdin.
fn prompt_line(prompt: &str) -> String {
    eprint!("{prompt}");
    std::io::stderr().flush().ok();
    read_line_trimmed()
}

fn read_line_trimmed() -> String {
    let mut s = String::new();
    std::io::stdin().read_line(&mut s).ok();
    s.trim().to_string()
}

/// Prompt for a secret: echo suppressed on a terminal, plain read when stdin
/// is a pipe (scripts, tests).
fn prompt_password(prompt: &str) -> String {
    if std::io::stdin().is_terminal()
        && let Ok(s) = rpassword::prompt_password(prompt)
    {
        return s;
    }
    eprint!("{prompt}");
    std::io::stderr().flush().ok();
    read_line_trimmed()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_host_and_port() {
        assert_eq!(
            split_host_port("db.lan:5000"),
            (Some("db.lan".to_string()), Some(5000))
        );
        assert_eq!(split_host_port("db.lan"), (Some("db.lan".to_string()), None));
        assert_eq!(
            split_host_port("127.0.0.1"),
            (Some("127.0.0.1".to_string()), None)
        );
        // A non-numeric tail is part of the name.
        assert_eq!(
            split_host_port("db.lan:x"),
            (Some("db.lan:x".to_string()), None)
        );
    }

    #[test]
    fn fingerprint_comparison() {
        let fp = "sha256:00112233445566778899aabbccddeeff";
        let hex = "00112233445566778899aabbccddeeff";
        assert!(check_fingerprint(None, fp).is_ok());
        assert!(check_fingerprint(Some(fp), fp).is_ok());
        assert!(check_fingerprint(Some(hex), fp).is_ok());
        assert!(check_fingerprint(Some(&hex.to_uppercase()), fp).is_ok());
        assert!(check_fingerprint(Some("sha256:deadbeef"), fp).is_err());
    }

    #[test]
    fn pem_roundtrip() {
        let der: Vec<u8> = (0..200u8).collect();
        let pem = der_to_pem(&der);
        assert!(pem.starts_with("-----BEGIN CERTIFICATE-----\n"));
        assert!(pem.trim_end().ends_with("-----END CERTIFICATE-----"));
        let parsed = PinnedCert::from_bytes(pem.as_bytes()).unwrap();
        assert_eq!(parsed.der(), der.as_slice());
    }

    #[test]
    fn adhoc_profile_names_are_host_port() {
        assert_eq!(
            logical_name(&Some("db.lan".to_string()), None),
            "db.lan:4777"
        );
        assert_eq!(logical_name(&None, Some(5000)), "127.0.0.1:5000");
    }
}
