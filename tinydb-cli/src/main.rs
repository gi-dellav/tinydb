#![forbid(unsafe_code)]

use std::io::{BufRead, IsTerminal, Write};

use tokio::io::{AsyncRead, AsyncWrite};

use anyhow::Context;
use clap::{Args, Parser, Subcommand};
use serde_json::{Value, json};
use tinydb_client_lib::Client;
use tinydb_client_lib::pinned::{self, PinnedCert};
use tinydb_client_lib::store::{DEFAULT_PORT, Profile, Store};
use tinydb_proto_lib::{OP_READ, OP_WRITE, Response};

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
    /// Manage server-side database snapshots (admin only).
    Backup(BackupArgs),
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
    /// Change a password: your own (Standard or Admin), or another user's (Admin).
    Passwd(PasswdArgs),
}

#[derive(Debug, Args)]
struct PasswdArgs {
    /// User whose password to change (Admin only). Omit for your own.
    username: Option<String>,
    /// New password (or env TINYDB_NEW_PASS, else prompt).
    #[arg(long, env = "TINYDB_NEW_PASS")]
    new_password: Option<String>,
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
struct BackupArgs {
    #[command(subcommand)]
    command: BackupCommand,
}

#[derive(Debug, Subcommand)]
enum BackupCommand {
    /// Snapshot a database (online copy; the server keeps running).
    Create {
        #[arg(long)]
        db: String,
    },
    /// List snapshots, newest first (all databases when --db is omitted).
    List {
        #[arg(long)]
        db: Option<String>,
    },
    /// Delete one snapshot. Irreversible.
    Delete {
        #[arg(long)]
        db: String,
        #[arg(long)]
        id: String,
    },
    /// Replace a database with a snapshot. The server keeps an undo snapshot.
    Restore {
        #[arg(long)]
        db: String,
        #[arg(long)]
        id: String,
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
    let mut out = std::io::stdout();
    let result = execute(&mut client, command, as_json, &target.password, &mut out).await;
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

    // Certificate: --insecure > --trust-cert > explicit fetch > saved pin >
    // the local server's cert.pem (convenience for the loopback server only).
    // The explicit fetch sits above the saved pin so a fingerprint the user
    // typed is actually checked instead of quietly shadowed by what was stored.
    let want_fetch = cli.fetch_cert || cli.fingerprint.is_some();
    let cert_pem = if cli.insecure {
        None
    } else if let Some(path) = &cli.trust_cert {
        Some(read_pem_file(path)?)
    } else if want_fetch {
        let der = pinned::fetch_cert(&host, port).await?;
        let fingerprint = pinned::fingerprint(&der);
        check_fingerprint(cli.fingerprint.as_deref(), &fingerprint)?;
        eprintln!("pinned {fingerprint} for {host}:{port}");
        Some(pinned::der_to_pem(&der))
    } else if let Some(pem) = saved.as_ref().and_then(|p| p.cert_pem.clone()) {
        Some(pem)
    } else if let Some(path) = default_cert_path().filter(|p| p.exists() && is_loopback(&host)) {
        Some(read_pem_file(&path.to_string_lossy())?)
    } else {
        anyhow::bail!(
            "no pinned certificate for {host}:{port}\n  \
             first run: add --fetch-cert --fingerprint sha256:... (the fingerprint \
             the server prints as `tls sha256`), or run \
             `tinydb-cli server add NAME --host {host}:{port} --fingerprint sha256:...`"
        )
    };
    let tls = tls_config(cert_pem.as_deref(), cli.insecure)?;

    let user = match cli
        .user
        .clone()
        .or_else(|| saved.as_ref().and_then(|p| p.user.clone()))
    {
        Some(user) => user,
        None => prompt_line(&format!("\nUsername for {host}:{port}: "))?,
    };
    let saved_password = saved.as_ref().and_then(|p| p.password.clone());
    let password_from_store = cli.password.is_none() && saved_password.is_some();
    let password = match cli.password.clone().or(saved_password) {
        Some(password) => password,
        None => prompt_password(&format!("Password for {user}@{host}:{port}: "))?,
    };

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
        Some((host, port)) if !host.is_empty() && !host.contains(':') => {
            match port.parse::<u16>() {
                Ok(p) => (Some(host.to_string()), Some(p)),
                Err(_) => (Some(s.to_string()), None),
            }
        }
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

/// True for the names a server on this machine answers to. The local
/// `cert.pem` fallback is only offered for these: a remote host must be pinned.
fn is_loopback(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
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
    // A certificate fetched over the wire is only worth pinning if its
    // fingerprint was known beforehand: the *first* connection is exactly the
    // one a relay in the middle can answer, and whatever it presents would
    // then be pinned as "the server" forever. So fetching without a
    // fingerprint to compare against is refused, not waved through.
    let Some(expected) = expected else {
        anyhow::bail!(
            "refusing to pin a certificate nobody vouched for ({actual})\n  \
             check it against the `tls sha256` line the server prints at startup, \
             then pass --fingerprint {actual}"
        );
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

    let user = match a
        .user
        .clone()
        .or_else(|| existing.as_ref().and_then(|p| p.user.clone()))
    {
        Some(user) => user,
        None => prompt_line(&format!("\nUsername for {host}:{port}: "))?,
    };
    let password = match a
        .password
        .clone()
        .or_else(|| existing.as_ref().and_then(|p| p.password.clone()))
    {
        Some(password) => password,
        None => prompt_password(&format!("Password for {user}@{host}:{port}: "))?,
    };

    let cert_pem = if a.insecure {
        eprintln!(
            "warning: --insecure: nothing pinned, and the password is not saved for '{name}'"
        );
        None
    } else if let Some(path) = &a.cert {
        let pem = read_pem_file(path)?;
        // An explicit --fingerprint is honoured however the certificate was
        // obtained, not only when it was fetched.
        if a.fingerprint.is_some() {
            let pin = pinned::PinnedCert::from_bytes(pem.as_bytes())?;
            check_fingerprint(a.fingerprint.as_deref(), pin.fingerprint())?;
        }
        Some(pem)
    } else {
        let der = pinned::fetch_cert(&host, port)
            .await
            .with_context(|| format!("fetch certificate from {host}:{port}"))?;
        let fingerprint = pinned::fingerprint(&der);
        check_fingerprint(a.fingerprint.as_deref(), &fingerprint)?;
        println!("pinned {fingerprint} from {host}:{port}");
        Some(pinned::der_to_pem(&der))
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
            // A password learned over a connection that verified nothing is
            // not one to keep: `--insecure` leaves the profile with the host
            // and the user, and the prompt asks again next time.
            password: (!a.insecure).then(|| password.clone()),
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

async fn execute<S, W>(
    client: &mut Client<S>,
    command: Command,
    as_json: bool,
    password: &str,
    out: &mut W,
) -> anyhow::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
    W: Write,
{
    match command {
        Command::Read(q) => {
            let sql = sql_or_stdin(q.sql)?;
            let params = parse_params(&q.params)?;
            let resp = client.query(OP_READ, &q.db, &sql, &params).await?;
            print_read(&resp, as_json, out)?;
        }
        Command::Write(q) => {
            let sql = sql_or_stdin(q.sql)?;
            let params = parse_params(&q.params)?;
            let resp = client.query(OP_WRITE, &q.db, &sql, &params).await?;
            print_write(&resp, as_json, out)?;
        }
        Command::Batch(b) => {
            let sqls = sqls_or_stdin(b.sqls)?;
            let params = parse_params(&b.params)?;
            let resp = client.batch(&b.db, &sqls, &params).await?;
            print_write(&resp, as_json, out)?;
            if !as_json {
                writeln!(out, "{} statement(s) committed", sqls.len())?;
            }
        }
        // Handled before connecting.
        Command::Server(_) => {}
        Command::Stats => {
            let resp = client.stats().await?;
            if as_json {
                writeln!(out, "{}", serde_json::to_string_pretty(&resp)?)?;
            } else {
                let stats = resp.stats.clone().unwrap_or_default();
                print_stats(&stats, out)?;
            }
        }
        Command::Db(d) => match d.command {
            DbCommand::List => {
                let resp = client.db_list().await?;
                if as_json {
                    writeln!(out, "{}", serde_json::to_string_pretty(&resp)?)?;
                } else {
                    for name in resp.databases.unwrap_or_default() {
                        writeln!(out, "{name}")?;
                    }
                }
            }
            DbCommand::Create { database } => {
                let resp = client.db_create(&database).await?;
                if as_json {
                    writeln!(out, "{}", serde_json::to_string_pretty(&resp)?)?;
                } else {
                    writeln!(out, "database '{database}' created")?;
                }
            }
            DbCommand::Drop { database, yes } => {
                if !yes && !confirm_drop(&database) {
                    anyhow::bail!(
                        "aborted: '{database}' not dropped \
                         (pass --yes to drop without confirmation)"
                    );
                }
                let resp = client.db_drop(&database).await?;
                if as_json {
                    writeln!(out, "{}", serde_json::to_string_pretty(&resp)?)?;
                } else {
                    writeln!(out, "database '{database}' dropped")?;
                }
            }
        },
        Command::Backup(b) => match b.command {
            BackupCommand::Create { db } => {
                let resp = client.db_backup(&db).await?;
                if as_json {
                    writeln!(out, "{}", serde_json::to_string_pretty(&resp)?)?;
                } else {
                    match resp.backup {
                        Some(info) => writeln!(
                            out,
                            "snapshot '{}' of '{db}' ({} bytes)",
                            info.id, info.bytes
                        )?,
                        None => writeln!(out, "snapshot of '{db}' created")?,
                    }
                }
            }
            BackupCommand::List { db } => {
                let resp = client.db_backups(db.as_deref()).await?;
                if as_json {
                    writeln!(out, "{}", serde_json::to_string_pretty(&resp)?)?;
                } else {
                    print_backups(&resp.backups.unwrap_or_default(), out);
                }
            }
            BackupCommand::Delete { db, id } => {
                let resp = client.db_backup_delete(&db, &id).await?;
                if as_json {
                    writeln!(out, "{}", serde_json::to_string_pretty(&resp)?)?;
                } else {
                    writeln!(out, "deleted snapshot '{id}' of '{db}'")?;
                }
            }
            BackupCommand::Restore { db, id, yes } => {
                if !yes && !confirm_typed(&db, "replace it with the snapshot") {
                    anyhow::bail!(
                        "aborted: '{db}' not restored (pass --yes to restore without \
                         confirmation)"
                    );
                }
                let resp = client.db_restore(&db, &id).await?;
                if as_json {
                    writeln!(out, "{}", serde_json::to_string_pretty(&resp)?)?;
                } else {
                    writeln!(out, "database '{db}' restored from snapshot '{id}'")?;
                    if let Some(undo) = resp.backup {
                        writeln!(
                            out,
                            "undo: snapshot '{}' holds the data as it was just before \
                             (restore it with `backup restore --db {db} --id {}`)",
                            undo.id, undo.id
                        )?;
                    }
                }
            }
        },
        Command::Users(u) => match u.command {
            UsersCommand::List => {
                let resp = client
                    .query(
                        OP_READ,
                        "#users",
                        "SELECT username, role FROM users ORDER BY username",
                        &[],
                    )
                    .await?;
                print_read(&resp, as_json, out)?;
            }
            UsersCommand::Add(a) => {
                if a.role != "Standard" && a.role != "Admin" {
                    anyhow::bail!("role must be Standard or Admin");
                }
                let new_pw = match a.new_password {
                    Some(pw) => pw,
                    None => prompt_password(&format!("new password for {}: ", a.username))?,
                };
                // The password becomes a verifier here: the server never sees
                // one, not even from an Admin. It also refuses a short one, so
                // this check just says so before connecting.
                let resp = client.user_add(&a.username, &a.role, &new_pw).await?;
                if as_json {
                    writeln!(out, "{}", serde_json::to_string_pretty(&resp)?)?;
                } else {
                    writeln!(out, "user '{}' created with role {}", a.username, a.role)?;
                }
            }
            UsersCommand::Passwd(p) => {
                let new_password = match p.new_password {
                    Some(pw) => pw,
                    None => prompt_password("new password: ")?,
                };
                // The login password proves a self-service change to the
                // server; an Admin reset ignores it, so sending the proof is
                // never wrong. Neither password crosses the wire: the old one
                // is proved, the new one goes as a verifier.
                let resp = client
                    .passwd(p.username.as_deref(), Some(password), &new_password)
                    .await?;
                let who = p
                    .username
                    .clone()
                    .unwrap_or_else(|| "your account".to_string());
                if as_json {
                    writeln!(out, "{}", serde_json::to_string_pretty(&resp)?)?;
                } else {
                    writeln!(out, "password changed for {who}")?;
                }
            }
            UsersCommand::Remove { username } => {
                let resp = client
                    .query(
                        OP_WRITE,
                        "#users",
                        "DELETE FROM users WHERE username = ?1",
                        &[json!(username)],
                    )
                    .await?;
                if as_json {
                    writeln!(out, "{}", serde_json::to_string_pretty(&resp)?)?;
                } else if resp.rows_affected.unwrap_or(0) == 0 {
                    writeln!(out, "no such user '{username}'")?;
                } else {
                    writeln!(out, "user '{username}' removed")?;
                }
            }
        },
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Output + input helpers
// ---------------------------------------------------------------------------

fn print_read<W: Write>(resp: &Response, as_json: bool, out: &mut W) -> anyhow::Result<()> {
    if as_json {
        writeln!(out, "{}", serde_json::to_string_pretty(resp)?)?;
        return Ok(());
    }
    let cols = resp.columns.clone().unwrap_or_default();
    let rows = resp.rows.clone().unwrap_or_default();
    if cols.is_empty() {
        writeln!(out, "(no columns)")?;
        return Ok(());
    }
    let cells: Vec<Vec<String>> = rows
        .iter()
        .map(|r| r.iter().map(cell_text).collect())
        .collect();
    // Widths are counted in characters because `{:<w$}` pads by characters:
    // measuring bytes would misalign every table with non-ASCII text.
    let mut widths: Vec<usize> = cols.iter().map(|c| c.chars().count().min(60)).collect();
    for row in &cells {
        for (i, c) in row.iter().enumerate() {
            if i < widths.len() {
                widths[i] = widths[i].max(c.chars().count().min(60));
            }
        }
    }
    let header: Vec<String> = cols
        .iter()
        .enumerate()
        .map(|(i, c)| format!("{:<w$}", truncate(c, 60), w = widths[i]))
        .collect();
    writeln!(out, "{}", header.join(" | "))?;
    let sep: Vec<String> = widths.iter().map(|w| "-".repeat(*w)).collect();
    writeln!(out, "{}", sep.join("-+-"))?;
    for row in &cells {
        let line: Vec<String> = row
            .iter()
            .enumerate()
            .map(|(i, c)| {
                format!(
                    "{:<w$}",
                    truncate(c, 60),
                    w = widths.get(i).copied().unwrap_or(0)
                )
            })
            .collect();
        writeln!(out, "{}", line.join(" | "))?;
    }
    let n = resp.row_count.unwrap_or(cells.len());
    writeln!(out, "({n} row{})", if n == 1 { "" } else { "s" })?;
    Ok(())
}

fn print_write<W: Write>(resp: &Response, as_json: bool, out: &mut W) -> anyhow::Result<()> {
    if as_json {
        writeln!(out, "{}", serde_json::to_string_pretty(resp)?)?;
        return Ok(());
    }
    let affected = resp.rows_affected.unwrap_or(0);
    let rowid = resp.last_insert_rowid.unwrap_or(0);
    writeln!(
        out,
        "OK (rows_affected={affected}, last_insert_rowid={rowid})"
    )?;
    Ok(())
}

fn print_backups<W: Write>(list: &[tinydb_proto_lib::BackupInfo], out: &mut W) {
    if list.is_empty() {
        let _ = writeln!(out, "no snapshots");
        return;
    }
    let _ = writeln!(
        out,
        "{:<24} {:<20} {:>10} {:>10}",
        "ID", "DATABASE", "SIZE", "AGE"
    );
    for b in list {
        let _ = writeln!(
            out,
            "{:<24} {:<20} {:>10} {:>10}",
            b.id,
            b.db,
            human_bytes(b.bytes),
            human_age(b.created_ms)
        );
    }
}

fn human_bytes(n: u64) -> String {
    const KIB: f64 = 1024.0;
    let n = n as f64;
    if n < KIB {
        format!("{n} B")
    } else if n < KIB * KIB {
        format!("{:.1} KiB", n / KIB)
    } else {
        format!("{:.1} MiB", n / (KIB * KIB))
    }
}

fn human_age(created_ms: u64) -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let secs = now.saturating_sub(created_ms) / 1000;
    match secs {
        0..=59 => format!("{secs}s"),
        60..=3599 => format!("{}m", secs / 60),
        3600..=86399 => format!("{}h", secs / 3600),
        _ => format!("{}d", secs / 86400),
    }
}

fn cell_text(v: &Value) -> String {
    let raw = match v {
        Value::Null => "NULL".to_string(),
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        Value::Bool(b) => b.to_string(),
        other => other.to_string(),
    };
    // The cell is server data printed on the operator's terminal, so it is
    // kept to one visible line: an ESC in a value could repaint the table, and
    // a newline or a tab breaks the column padding.
    raw.chars()
        .map(|c| match c {
            '\n' => "\\n".to_string(),
            '\r' => "\\r".to_string(),
            '\t' => " ".to_string(),
            c if c.is_control() => "?".to_string(),
            c => c.to_string(),
        })
        .collect()
}

fn truncate(s: &str, max: usize) -> String {
    // Trim by characters, not bytes: a byte offset can land inside a
    // multi-byte character and panic on ordinary Unicode data.
    if s.chars().count() <= max {
        return s.to_string();
    }
    let head: String = s.chars().take(max.saturating_sub(1)).collect();
    format!("{head}…")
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
            serde_json::from_str(s).with_context(|| {
                format!("--param is not valid JSON: {s} (quote strings: '\"abc\"')")
            })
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

fn print_stats<W: Write>(s: &Value, out: &mut W) -> anyhow::Result<()> {
    let int = |p: &[&str]| -> String {
        let mut v = s;
        for k in p {
            v = &v[*k];
        }
        v.as_u64()
            .map(|n| n.to_string())
            .unwrap_or_else(|| "-".into())
    };
    let avg = |p: &[&str]| -> String {
        let mut v = s;
        for k in p {
            v = &v[*k];
        }
        v.as_f64()
            .map(|f| format!("{f:.1}ms"))
            .unwrap_or_else(|| "-".into())
    };
    writeln!(
        out,
        "{:<8} {:>8} {:>7} {:>6} {:>9}",
        "op", "total", "errors", "slow", "avg"
    )?;
    for path in ["reads", "writes", "batches"] {
        writeln!(
            out,
            "{:<8} {:>8} {:>7} {:>6} {:>9}",
            path,
            int(&[path, "total"]),
            int(&[path, "errors"]),
            int(&[path, "slow"]),
            avg(&[path, "avg_ms"]),
        )?;
    }
    writeln!(
        out,
        "batches: {} statements committed",
        int(&["batches", "statements"])
    )?;
    writeln!(
        out,
        "read_pool: {} hits, {} misses",
        int(&["read_pool", "hits"]),
        int(&["read_pool", "misses"])
    )?;
    Ok(())
}

/// Destructive operations ask the user to retype the name. With no terminal
/// (script, pipe) this refuses rather than acting on a guess.
fn confirm_typed(name: &str, what: &str) -> bool {
    if !std::io::stdin().is_terminal() {
        return false;
    }
    prompt_line(&format!("type '{name}' to {what}: ")).is_ok_and(|typed| typed == name)
}

fn confirm_drop(name: &str) -> bool {
    confirm_typed(name, "confirm irreversible deletion")
}

/// Prompt for a non-secret value on stderr, then read one line from stdin.
fn prompt_line(prompt: &str) -> anyhow::Result<String> {
    eprint!("{prompt}");
    std::io::stderr().flush().ok();
    Ok(read_line()?.trim().to_string())
}

/// One line from stdin with only the line terminator removed. `trim()` would
/// eat a trailing space, and then `printf 'secret \n'` would authenticate with
/// a different password than the same secret typed at a terminal.
fn read_line() -> anyhow::Result<String> {
    let mut s = String::new();
    if std::io::stdin().read_line(&mut s).context("read stdin")? == 0 {
        anyhow::bail!("unexpected end of input (stdin is closed)");
    }
    Ok(s.trim_end_matches(['\r', '\n']).to_string())
}

/// Prompt for a secret: echo suppressed on a terminal, plain read when stdin
/// is a pipe (scripts, tests).
fn prompt_password(prompt: &str) -> anyhow::Result<String> {
    let password = if std::io::stdin().is_terminal() {
        // No fallback to a visible read: a prompt that cannot be read from the
        // terminal is an error, not permission to echo the password.
        rpassword::prompt_password(prompt).context("read password from terminal")?
    } else {
        eprint!("{prompt}");
        std::io::stderr().flush().ok();
        read_line()?
    };
    if password.is_empty() {
        anyhow::bail!("no password given");
    }
    Ok(password)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The login password the scripted client "typed".
    const SELF_PW: &str = "old-pw";

    #[test]
    fn splits_host_and_port() {
        assert_eq!(
            split_host_port("db.lan:5000"),
            (Some("db.lan".to_string()), Some(5000))
        );
        assert_eq!(
            split_host_port("db.lan"),
            (Some("db.lan".to_string()), None)
        );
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
        // No fingerprint to compare against: refuse rather than trust whatever
        // answered (first contact is the one a relay can win).
        assert!(check_fingerprint(None, fp).is_err());
        assert!(check_fingerprint(Some(fp), fp).is_ok());
        assert!(check_fingerprint(Some(hex), fp).is_ok());
        assert!(check_fingerprint(Some(&hex.to_uppercase()), fp).is_ok());
        assert!(check_fingerprint(Some("sha256:deadbeef"), fp).is_err());
    }

    #[test]
    fn adhoc_profile_names_are_host_port() {
        assert_eq!(
            logical_name(&Some("db.lan".to_string()), None),
            "db.lan:4777"
        );
        assert_eq!(logical_name(&None, Some(5000)), "127.0.0.1:5000");
    }

    #[test]
    fn backup_subcommands_parse() {
        let cli = Cli::parse_from(["tinydb-cli", "backup", "create", "--db", "shop"]);
        let Command::Backup(b) = cli.command else {
            panic!("expected the backup command");
        };
        assert!(matches!(b.command, BackupCommand::Create { ref db } if db == "shop"));

        let cli = Cli::parse_from(["tinydb-cli", "backup", "list"]);
        let Command::Backup(b) = cli.command else {
            panic!("expected the backup command");
        };
        // No --db lists every database.
        assert!(matches!(b.command, BackupCommand::List { db: None }));

        let cli = Cli::parse_from([
            "tinydb-cli",
            "backup",
            "restore",
            "--db",
            "shop",
            "--id",
            "b1",
            "--yes",
        ]);
        let Command::Backup(b) = cli.command else {
            panic!("expected the backup command");
        };
        assert!(matches!(
            b.command,
            BackupCommand::Restore { ref db, ref id, yes: true } if db == "shop" && id == "b1"
        ));

        // `--id` is mandatory: "restore the latest" is never offered.
        assert!(Cli::try_parse_from(["tinydb-cli", "backup", "restore", "--db", "shop"]).is_err());
    }

    #[test]
    fn snapshot_sizes_and_ages_are_readable() {
        assert_eq!(human_bytes(512), "512 B");
        assert_eq!(human_bytes(2048), "2.0 KiB");
        assert_eq!(human_bytes(5 * 1024 * 1024), "5.0 MiB");
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        assert_eq!(human_age(now), "0s");
        assert_eq!(human_age(now - 90_000), "1m");
        assert_eq!(human_age(now - 7_200_000), "2h");
        assert_eq!(human_age(now - 172_800_000), "2d");
        // A clock skew (mtime in the future) must not panic.
        assert_eq!(human_age(now + 60_000), "0s");
    }

    // -----------------------------------------------------------------------
    // Command execution against a scripted in-memory tinydb.
    // -----------------------------------------------------------------------

    use tinydb_proto_lib::testing::FakeAccount;
    use tinydb_proto_lib::{
        OP_LOGIN, OP_PASSWD, OP_USER_ADD, Request, decode_request, encode_response,
    };
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    type Seen = std::sync::Arc<std::sync::Mutex<Vec<Request>>>;

    /// A scripted tinydb over an in-memory pipe: the login is answered for
    /// real (as `SELF_PW`'s account), every other request with the queued
    /// replies in order, and every request it saw is recorded.
    fn script(replies: Vec<Response>) -> (Client<tokio::io::DuplexStream>, Seen) {
        let (client_side, server_side) = tokio::io::duplex(64 * 1024);
        let (mut rd, mut wr) = tokio::io::split(server_side);
        let seen: Seen = std::sync::Arc::default();
        let recorder = seen.clone();
        tokio::spawn(async move {
            let mut lines = BufReader::new(&mut rd);
            let mut pending = replies.into_iter();
            let mut account = FakeAccount::new(SELF_PW).with_role("Admin");
            let mut logged_in = false;
            loop {
                // Stop once the script is spent and the login is done, so the
                // task ends instead of blocking on a client that holds the pipe
                // open.
                if logged_in && pending.len() == 0 {
                    break;
                }
                let mut line = String::new();
                if lines.read_line(&mut line).await.unwrap_or(0) == 0 {
                    break;
                }
                let req = decode_request(line.trim_end()).unwrap();
                // A login is never scripted: the fake account answers it whole.
                // A password change is: its final step takes the queued reply.
                let reply = match req.op.as_str() {
                    OP_LOGIN => {
                        // The proof is the second step: the login is done there.
                        logged_in = req.client_proof.is_some();
                        account.answer(&req, Response::ok(0))
                    }
                    OP_PASSWD if req.client_proof.is_some() => {
                        pending.next().and_then(|r| account.answer(&req, r))
                    }
                    OP_PASSWD => account.answer(&req, Response::ok(0)),
                    _ => pending.next(),
                };
                let Some(mut reply) = reply else {
                    break;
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
        (Client::new(client_side), seen)
    }

    /// Run one command; returns its result, everything it printed and every
    /// request the scripted server saw.
    async fn run(
        command: Command,
        as_json: bool,
        replies: Vec<Response>,
    ) -> (anyhow::Result<()>, String, Vec<Request>) {
        let (mut client, seen) = script(replies);
        let mut out = Vec::new();
        // The CLI logs in before it runs a command, and `passwd` proves the
        // caller's password, so the scripted server sees that login.
        let result = match client.login("alice", SELF_PW).await {
            Ok(_) => execute(&mut client, command, as_json, SELF_PW, &mut out).await,
            Err(e) => Err(e.into()),
        };
        // Every answered request was recorded before its reply was written, so
        // no waiting is needed here. The login exchange is not what a command
        // test is about, so it is dropped and the indexes stay on the command.
        let seen: Vec<Request> = std::mem::take(&mut *seen.lock().unwrap())
            .into_iter()
            .filter(|r| r.op != OP_LOGIN)
            .collect();
        (result, String::from_utf8(out).unwrap(), seen)
    }

    fn read(db: &str, sql: &str) -> Command {
        Command::Read(QueryArgs {
            db: db.into(),
            sql: Some(sql.into()),
            params: vec![],
        })
    }

    fn rows_reply(columns: &[&str], rows: Vec<Vec<Value>>) -> Response {
        let mut ok = Response::ok(0);
        ok.columns = Some(columns.iter().map(|c| c.to_string()).collect());
        ok.row_count = Some(rows.len());
        ok.rows = Some(rows);
        ok
    }

    #[tokio::test]
    async fn read_renders_an_aligned_table() {
        let ok = rows_reply(
            &["id", "name"],
            vec![vec![json!(1), json!("ada")], vec![json!(2), json!("grace")]],
        );
        let (result, out, seen) =
            run(read("shop", "SELECT id, name FROM t"), false, vec![ok]).await;
        result.unwrap();
        assert_eq!(
            out, "id | name \n---+------\n1  | ada  \n2  | grace\n(2 rows)\n",
            "{out}"
        );
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].op, OP_READ);
        assert_eq!(seen[0].db.as_deref(), Some("shop"));
        assert_eq!(seen[0].sql.as_deref(), Some("SELECT id, name FROM t"));
        // No params: the field stays absent, so old servers see the old shape.
        assert!(seen[0].params.is_none());
    }

    #[tokio::test]
    async fn read_truncates_wide_cells_but_keeps_the_count() {
        let ok = rows_reply(&["payload"], vec![vec![json!("x".repeat(80))]]);
        let (result, out, _) = run(read("shop", "SELECT payload FROM t"), false, vec![ok]).await;
        result.unwrap();
        let cell = out.lines().nth(2).unwrap();
        assert_eq!(cell.chars().count(), 60, "{cell}");
        assert!(cell.ends_with('…'), "{cell}");
        assert_eq!(out.lines().nth(3).unwrap(), "(1 row)");
    }

    #[tokio::test]
    async fn read_renders_null_and_nested_values() {
        let ok = rows_reply(&["n", "doc"], vec![vec![Value::Null, json!({"a": [1, 2]})]]);
        let (result, out, _) = run(read("shop", "SELECT n, doc FROM t"), false, vec![ok]).await;
        result.unwrap();
        assert!(out.contains("NULL"), "{out}");
        assert!(out.contains(r#"{"a":[1,2]}"#), "{out}");
    }

    #[tokio::test]
    async fn read_without_columns_says_so() {
        let (result, out, _) = run(
            read("shop", "EXPLAIN SELECT 1"),
            false,
            vec![Response::ok(0)],
        )
        .await;
        result.unwrap();
        assert_eq!(out, "(no columns)\n");
    }

    #[tokio::test]
    async fn read_json_is_the_raw_response() {
        let ok = rows_reply(&["n"], vec![vec![json!(1)]]);
        let (result, out, _) = run(read("shop", "SELECT 1"), true, vec![ok]).await;
        result.unwrap();
        let parsed: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(parsed["ok"], json!(true));
        assert_eq!(parsed["rows"], json!([[1]]));
    }

    #[tokio::test]
    async fn server_errors_are_passed_through() {
        let (result, out, _) = run(
            read("shop", "SELECT * FROM nope"),
            false,
            vec![Response::err(0, "no such table: nope")],
        )
        .await;
        assert!(result.unwrap_err().to_string().contains("no such table"));
        assert_eq!(out, "");
    }

    #[tokio::test]
    async fn write_reports_rows_affected_and_rowid() {
        let mut ok = Response::ok(0);
        ok.rows_affected = Some(3);
        ok.last_insert_rowid = Some(7);
        let command = Command::Write(QueryArgs {
            db: "shop".into(),
            sql: Some("UPDATE t SET n = ?1".into()),
            params: vec!["42".into()],
        });
        let (result, out, seen) = run(command, false, vec![ok]).await;
        result.unwrap();
        assert_eq!(out, "OK (rows_affected=3, last_insert_rowid=7)\n");
        assert_eq!(seen[0].op, OP_WRITE);
        assert_eq!(seen[0].params.clone().unwrap(), vec![json!(42)]);
    }

    #[tokio::test]
    async fn write_json_is_the_raw_response() {
        let mut ok = Response::ok(0);
        ok.rows_affected = Some(1);
        let command = Command::Write(QueryArgs {
            db: "shop".into(),
            sql: Some("DELETE FROM t".into()),
            params: vec![],
        });
        let (result, out, _) = run(command, true, vec![ok]).await;
        result.unwrap();
        let parsed: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(parsed["rows_affected"], json!(1));
    }

    #[tokio::test]
    async fn batch_sends_every_statement_in_one_request() {
        let mut ok = Response::ok(0);
        ok.statements = Some(2);
        ok.rows_affected = Some(2);
        let command = Command::Batch(BatchArgs {
            db: "shop".into(),
            sqls: vec![
                "INSERT INTO t VALUES(?1)".into(),
                "UPDATE t SET n = 0".into(),
            ],
            params: vec!["7".into()],
        });
        let (result, out, seen) = run(command, false, vec![ok]).await;
        result.unwrap();
        assert!(out.ends_with("2 statement(s) committed\n"), "{out}");
        assert_eq!(seen.len(), 1, "one request, one transaction");
        assert_eq!(seen[0].op, tinydb_proto_lib::OP_WRITE_BATCH);
        assert_eq!(seen[0].sqls.clone().unwrap().len(), 2);
        assert_eq!(seen[0].params.clone().unwrap(), vec![json!(7)]);
    }

    #[tokio::test]
    async fn batch_json_does_not_add_the_summary_line() {
        let mut ok = Response::ok(0);
        ok.statements = Some(1);
        let command = Command::Batch(BatchArgs {
            db: "shop".into(),
            sqls: vec!["INSERT INTO t VALUES(1)".into()],
            params: vec![],
        });
        let (result, out, _) = run(command, true, vec![ok]).await;
        result.unwrap();
        assert!(!out.contains("committed"), "{out}");
        assert!(serde_json::from_str::<Value>(&out).is_ok(), "{out}");
    }

    #[tokio::test]
    async fn stats_render_counters_and_averages() {
        let mut ok = Response::ok(0);
        ok.stats = Some(json!({
            "reads": {"total": 3, "errors": 0, "slow": 1, "avg_ms": 1.25},
            "writes": {"total": 1, "errors": 0, "slow": 0, "avg_ms": 2.0},
            "batches": {"total": 1, "errors": 0, "slow": 0, "avg_ms": 3.5, "statements": 2},
            "read_pool": {"hits": 4, "misses": 1}
        }));
        let (result, out, seen) = run(Command::Stats, false, vec![ok]).await;
        result.unwrap();
        assert!(out.contains("1.2ms"), "{out}");
        assert!(out.contains("2.0ms"), "{out}");
        assert!(out.contains("batches: 2 statements committed"), "{out}");
        assert!(out.contains("read_pool: 4 hits, 1 misses"), "{out}");
        assert_eq!(out.lines().count(), 6, "{out}");
        assert_eq!(seen[0].op, tinydb_proto_lib::OP_STATS);
    }

    #[tokio::test]
    async fn stats_without_payload_render_dashes() {
        let (result, out, _) = run(Command::Stats, false, vec![Response::ok(0)]).await;
        result.unwrap();
        assert!(out.contains("batches: - statements committed"), "{out}");
        assert!(out.contains("read_pool: - hits, - misses"), "{out}");
    }

    #[tokio::test]
    async fn stats_json_is_the_raw_response() {
        let (result, out, _) = run(Command::Stats, true, vec![Response::ok(0)]).await;
        result.unwrap();
        assert!(serde_json::from_str::<Value>(&out).is_ok(), "{out}");
    }

    #[tokio::test]
    async fn db_list_prints_one_name_per_line() {
        let mut ok = Response::ok(0);
        ok.databases = Some(vec!["blog".into(), "shop".into()]);
        let command = Command::Db(DbArgs {
            command: DbCommand::List,
        });
        let (result, out, seen) = run(command, false, vec![ok]).await;
        result.unwrap();
        assert_eq!(out, "blog\nshop\n");
        assert_eq!(seen[0].op, tinydb_proto_lib::OP_DB_LIST);
    }

    #[tokio::test]
    async fn db_create_and_drop_report_their_effect() {
        let create = Command::Db(DbArgs {
            command: DbCommand::Create {
                database: "shop".into(),
            },
        });
        let (result, out, seen) = run(create, false, vec![Response::ok(0)]).await;
        result.unwrap();
        assert_eq!(out, "database 'shop' created\n");
        assert_eq!(seen[0].op, tinydb_proto_lib::OP_DB_CREATE);
        assert_eq!(seen[0].db.as_deref(), Some("shop"));

        let drop = Command::Db(DbArgs {
            command: DbCommand::Drop {
                database: "shop".into(),
                yes: true,
            },
        });
        let (result, out, seen) = run(drop, false, vec![Response::ok(0)]).await;
        result.unwrap();
        assert_eq!(out, "database 'shop' dropped\n");
        assert_eq!(seen[0].op, tinydb_proto_lib::OP_DB_DROP);
    }

    #[tokio::test]
    async fn db_commands_honour_json() {
        let mut ok = Response::ok(0);
        ok.databases = Some(vec!["shop".into()]);
        let command = Command::Db(DbArgs {
            command: DbCommand::List,
        });
        let (result, out, _) = run(command, true, vec![ok]).await;
        result.unwrap();
        assert!(out.contains("\"databases\""), "{out}");
    }

    fn snapshot(id: &str, db: &str, bytes: u64, created_ms: u64) -> tinydb_proto_lib::BackupInfo {
        tinydb_proto_lib::BackupInfo {
            id: id.into(),
            db: db.into(),
            bytes,
            created_ms,
        }
    }

    #[tokio::test]
    async fn backup_create_reports_the_snapshot() {
        let mut ok = Response::ok(0);
        ok.backup = Some(Box::new(snapshot("b1", "shop", 2048, 0)));
        let command = Command::Backup(BackupArgs {
            command: BackupCommand::Create { db: "shop".into() },
        });
        let (result, out, seen) = run(command, false, vec![ok]).await;
        result.unwrap();
        assert_eq!(out, "snapshot 'b1' of 'shop' (2048 bytes)\n");
        assert_eq!(seen[0].op, tinydb_proto_lib::OP_DB_BACKUP);
        assert_eq!(seen[0].backup, None, "create names no snapshot id");
    }

    #[tokio::test]
    async fn backup_create_without_details_still_reports_success() {
        let command = Command::Backup(BackupArgs {
            command: BackupCommand::Create { db: "shop".into() },
        });
        let (result, out, _) = run(command, false, vec![Response::ok(0)]).await;
        result.unwrap();
        assert_eq!(out, "snapshot of 'shop' created\n");
    }

    #[tokio::test]
    async fn backup_list_renders_a_table_or_says_none() {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        let mut ok = Response::ok(0);
        ok.backups = Some(vec![snapshot("b1", "shop", 5_242_880, now - 90_000)]);
        let command = Command::Backup(BackupArgs {
            command: BackupCommand::List {
                db: Some("shop".into()),
            },
        });
        let (result, out, seen) = run(command, false, vec![ok]).await;
        result.unwrap();
        assert!(out.starts_with("ID "), "{out}");
        assert!(out.contains("b1"), "{out}");
        assert!(out.contains("5.0 MiB"), "{out}");
        assert!(out.contains("1m"), "{out}");
        assert_eq!(seen[0].op, tinydb_proto_lib::OP_DB_BACKUPS);
        assert_eq!(seen[0].db.as_deref(), Some("shop"));

        let (result, out, _) = run(
            Command::Backup(BackupArgs {
                command: BackupCommand::List { db: None },
            }),
            false,
            vec![Response::ok(0)],
        )
        .await;
        result.unwrap();
        assert_eq!(out, "no snapshots\n");
    }

    #[tokio::test]
    async fn backup_delete_and_restore_name_the_snapshot() {
        let delete = Command::Backup(BackupArgs {
            command: BackupCommand::Delete {
                db: "shop".into(),
                id: "b1".into(),
            },
        });
        let (result, out, seen) = run(delete, false, vec![Response::ok(0)]).await;
        result.unwrap();
        assert_eq!(out, "deleted snapshot 'b1' of 'shop'\n");
        assert_eq!(seen[0].op, tinydb_proto_lib::OP_DB_BACKUP_DELETE);
        assert_eq!(seen[0].backup.as_deref(), Some("b1"));

        let mut ok = Response::ok(0);
        ok.backup = Some(Box::new(snapshot("undo-9", "shop", 1, 0)));
        let restore = Command::Backup(BackupArgs {
            command: BackupCommand::Restore {
                db: "shop".into(),
                id: "b1".into(),
                yes: true,
            },
        });
        let (result, out, seen) = run(restore, false, vec![ok]).await;
        result.unwrap();
        assert!(out.contains("restored from snapshot 'b1'"), "{out}");
        assert!(out.contains("undo: snapshot 'undo-9'"), "{out}");
        assert_eq!(seen[0].op, tinydb_proto_lib::OP_DB_RESTORE);
        assert_eq!(seen[0].backup.as_deref(), Some("b1"));
    }

    #[tokio::test]
    async fn users_list_queries_the_users_database() {
        let ok = rows_reply(
            &["username", "role"],
            vec![vec![json!("alice"), json!("Admin")]],
        );
        let command = Command::Users(UsersArgs {
            command: UsersCommand::List,
        });
        let (result, out, seen) = run(command, false, vec![ok]).await;
        result.unwrap();
        assert!(out.contains("alice"), "{out}");
        assert_eq!(seen[0].op, OP_READ);
        assert_eq!(seen[0].db.as_deref(), Some("#users"));
        assert!(seen[0].sql.as_deref().unwrap().contains("FROM users"));
    }

    #[tokio::test]
    async fn users_add_sends_a_verifier_never_the_password() {
        let command = Command::Users(UsersArgs {
            command: UsersCommand::Add(AddUserArgs {
                username: "bob".into(),
                role: "Admin".into(),
                new_password: Some("s3cret-pw".into()),
            }),
        });
        let (result, out, seen) = run(command, false, vec![Response::ok(0)]).await;
        result.unwrap();
        assert_eq!(out, "user 'bob' created with role Admin\n");
        assert_eq!(seen[0].op, OP_USER_ADD);
        assert_eq!(seen[0].username.as_deref(), Some("bob"));
        assert_eq!(seen[0].role.as_deref(), Some("Admin"));
        let verifier = seen[0].new_verifier.as_deref().expect("a verifier");
        assert!(
            tinydb_proto_lib::scram::Verifier::parse(verifier)
                .unwrap()
                .matches("s3cret-pw")
        );
        // The password is in no field of the frame, and there is no SQL text
        // that could carry it into a `hash_password()` call.
        let frame = tinydb_proto_lib::encode_request(&seen[0]).unwrap();
        assert!(!frame.contains("s3cret-pw"), "{frame}");
        assert!(seen[0].sql.is_none());
    }

    #[tokio::test]
    async fn users_add_rejects_an_unknown_role_before_connecting() {
        let command = Command::Users(UsersArgs {
            command: UsersCommand::Add(AddUserArgs {
                username: "bob".into(),
                role: "Root".into(),
                new_password: Some("a-long-password".into()),
            }),
        });
        let (result, _, seen) = run(command, false, vec![Response::ok(0)]).await;
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("role must be Standard or Admin")
        );
        assert!(seen.is_empty(), "nothing was sent to the server");
    }

    #[tokio::test]
    async fn users_remove_reports_whether_a_row_went() {
        let remove = || {
            Command::Users(UsersArgs {
                command: UsersCommand::Remove {
                    username: "bob".into(),
                },
            })
        };
        let mut ok = Response::ok(0);
        ok.rows_affected = Some(1);
        let (result, out, seen) = run(remove(), false, vec![ok]).await;
        result.unwrap();
        assert_eq!(out, "user 'bob' removed\n");
        assert_eq!(seen[0].db.as_deref(), Some("#users"));
        assert_eq!(seen[0].params.clone().unwrap(), vec![json!("bob")]);

        let mut ok = Response::ok(0);
        ok.rows_affected = Some(0);
        let (result, out, _) = run(remove(), false, vec![ok]).await;
        result.unwrap();
        assert_eq!(out, "no such user 'bob'\n");
    }

    #[tokio::test]
    async fn users_passwd_proves_the_current_password_and_sends_a_verifier() {
        let command = Command::Users(UsersArgs {
            command: UsersCommand::Passwd(PasswdArgs {
                username: None,
                new_password: Some("n3w-password".into()),
            }),
        });
        let (result, out, seen) = run(command, false, vec![Response::ok(0)]).await;
        result.unwrap();
        assert_eq!(out, "password changed for your account\n");
        assert_eq!(seen.len(), 2, "a challenge, then the proof");
        assert_eq!(seen[0].op, OP_PASSWD);
        assert!(
            seen[0].username.is_none(),
            "no target means the caller's own account"
        );
        assert!(
            seen[0].client_nonce.is_some(),
            "step 1 asks for a challenge"
        );
        assert!(seen[1].client_proof.is_some(), "step 2 proves the old one");
        assert!(seen[1].server_nonce.is_some());
        let verifier = seen[1]
            .new_verifier
            .as_deref()
            .expect("the new password goes as a verifier, not as text");
        assert!(
            tinydb_proto_lib::scram::Verifier::parse(verifier)
                .unwrap()
                .matches("n3w-password"),
            "the verifier really is the new password's"
        );
        for req in &seen {
            let frame = serde_json::to_string(req).unwrap();
            assert!(
                !frame.contains(SELF_PW),
                "old password on the wire: {frame}"
            );
            assert!(
                !frame.contains("n3w-password"),
                "new password on the wire: {frame}"
            );
        }
        assert!(seen[1].sql.is_none(), "passwd carries no SQL text");
    }

    #[tokio::test]
    async fn users_passwd_names_another_user_for_an_admin_reset() {
        let command = Command::Users(UsersArgs {
            command: UsersCommand::Passwd(PasswdArgs {
                username: Some("bob".into()),
                new_password: Some("n3w-password".into()),
            }),
        });
        let (result, out, seen) = run(command, false, vec![Response::ok(0)]).await;
        result.unwrap();
        assert_eq!(out, "password changed for bob\n");
        assert_eq!(seen[0].username.as_deref(), Some("bob"));
    }

    #[tokio::test]
    async fn the_server_command_is_a_no_op_here() {
        let command = Command::Server(ServerArgs {
            command: ServerCommand::List,
        });
        let (result, out, seen) = run(command, false, vec![]).await;
        result.unwrap();
        assert_eq!(out, "");
        assert!(seen.is_empty(), "no connection is used for `server`");
    }

    #[tokio::test]
    async fn json_output_is_the_raw_response_for_every_command() {
        let add_user = |role: &str| {
            Command::Users(UsersArgs {
                command: UsersCommand::Add(AddUserArgs {
                    username: "bob".into(),
                    role: role.into(),
                    new_password: Some("a-long-password".into()),
                }),
            })
        };
        let commands = vec![
            read("shop", "SELECT 1"),
            Command::Write(QueryArgs {
                db: "shop".into(),
                sql: Some("INSERT INTO t VALUES(1)".into()),
                params: vec![],
            }),
            Command::Batch(BatchArgs {
                db: "shop".into(),
                sqls: vec!["INSERT INTO t VALUES(1)".into()],
                params: vec![],
            }),
            Command::Stats,
            Command::Db(DbArgs {
                command: DbCommand::List,
            }),
            Command::Db(DbArgs {
                command: DbCommand::Create {
                    database: "shop".into(),
                },
            }),
            Command::Db(DbArgs {
                command: DbCommand::Drop {
                    database: "shop".into(),
                    yes: true,
                },
            }),
            Command::Backup(BackupArgs {
                command: BackupCommand::Create { db: "shop".into() },
            }),
            Command::Backup(BackupArgs {
                command: BackupCommand::List { db: None },
            }),
            Command::Backup(BackupArgs {
                command: BackupCommand::Delete {
                    db: "shop".into(),
                    id: "b1".into(),
                },
            }),
            Command::Backup(BackupArgs {
                command: BackupCommand::Restore {
                    db: "shop".into(),
                    id: "b1".into(),
                    yes: true,
                },
            }),
            Command::Users(UsersArgs {
                command: UsersCommand::List,
            }),
            add_user("Admin"),
            Command::Users(UsersArgs {
                command: UsersCommand::Remove {
                    username: "bob".into(),
                },
            }),
        ];
        for command in commands {
            let (result, out, _) = run(command, true, vec![Response::ok(0)]).await;
            result.unwrap();
            // `--json` is the raw response, never a table or a summary line.
            let parsed: Value =
                serde_json::from_str(&out).unwrap_or_else(|e| panic!("not JSON ({e}): {out}"));
            assert_eq!(parsed["ok"], json!(true), "{out}");
        }
    }

    #[test]
    fn params_must_be_json() {
        assert_eq!(
            parse_params(&["42".into(), "null".into(), "\"abc\"".into()]).unwrap(),
            vec![json!(42), Value::Null, json!("abc")]
        );
        assert!(parse_params(&[]).unwrap().is_empty());
        let err = parse_params(&["abc".into()]).unwrap_err().to_string();
        assert!(err.contains("not valid JSON"), "{err}");
    }

    #[test]
    fn sql_comes_from_the_flag_when_given() {
        assert_eq!(sql_or_stdin(Some("SELECT 1".into())).unwrap(), "SELECT 1");
        assert_eq!(
            sqls_or_stdin(vec!["INSERT INTO t VALUES(1)".into()]).unwrap(),
            vec!["INSERT INTO t VALUES(1)"]
        );
    }

    #[test]
    fn cells_render_the_way_sqlite_users_expect() {
        assert_eq!(cell_text(&Value::Null), "NULL");
        assert_eq!(cell_text(&json!(1.5)), "1.5");
        assert_eq!(cell_text(&json!(true)), "true");
        assert_eq!(cell_text(&json!([1, 2])), "[1,2]");
        assert_eq!(truncate("short", 10), "short");
        assert_eq!(truncate("abcdef", 4), "abc…");
        // Counted in characters, so a multi-byte boundary cannot panic.
        assert_eq!(truncate("héllo wörld", 4), "hél…");
        assert_eq!(truncate("日本語のテキスト", 4), "日本語…");
        assert_eq!(truncate("héllo", 10), "héllo");
    }

    /// Non-ASCII rows must not misalign the table: widths are character
    /// counts, which is what `{:<w$}` pads by.
    #[test]
    fn tables_align_when_cells_hold_wide_characters() {
        let mut resp = Response::ok(1);
        resp.columns = Some(vec!["name".into(), "n".into()]);
        resp.rows = Some(vec![
            vec![json!("héllo"), json!(1)],
            vec![json!("日本語"), json!(2)],
        ]);
        resp.row_count = Some(2);
        let mut out = Vec::new();
        print_read(&resp, false, &mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        // Header, separator, two rows, and the row count.
        assert_eq!(lines.len(), 5, "{text}");
        // The header and both rows put the column bar at the same character
        // offset, and the separator's `+` joins the same two columns there.
        let bars: Vec<usize> = [lines[0], lines[2], lines[3]]
            .iter()
            .map(|l| l.chars().position(|c| c == '|').expect("a column bar"))
            .collect();
        assert!(bars.windows(2).all(|w| w[0] == w[1]), "{text}");
        assert_eq!(
            lines[1].chars().position(|c| c == '+'),
            Some(bars[0]),
            "{text}"
        );
    }

    #[test]
    fn fingerprints_are_shortened_for_listings() {
        assert_eq!(
            short_fingerprint("sha256:00112233445566778899aabbccddeeff"),
            "sha256:0011223344556677…"
        );
        // A short fingerprint is shown whole rather than panicking.
        assert_eq!(short_fingerprint("sha256:ab"), "sha256:ab…");
    }

    #[test]
    fn tls_config_insists_on_a_certificate_unless_insecure() {
        let err = tls_config(None, false).unwrap_err().to_string();
        assert!(err.contains("no pinned certificate"), "{err}");
        assert!(tls_config(None, true).is_ok());
        // Raw bytes are taken as a DER pin; an empty pin is rejected.
        assert!(tls_config(Some(""), false).is_err());
    }

    #[test]
    fn pem_files_are_read_and_validated() {
        let dir = std::env::temp_dir().join(format!("tinydb-cli-pem-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let good = dir.join("good.pem");
        std::fs::write(
            &good,
            "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
        )
        .unwrap();
        assert!(
            read_pem_file(&good.to_string_lossy())
                .unwrap()
                .contains("BEGIN")
        );

        let bad = dir.join("bad.pem");
        std::fs::write(&bad, "just a key\n").unwrap();
        let err = read_pem_file(&bad.to_string_lossy())
            .unwrap_err()
            .to_string();
        assert!(err.contains("does not contain a PEM certificate"), "{err}");

        let missing = dir.join("nope.pem");
        let err = read_pem_file(&missing.to_string_lossy())
            .unwrap_err()
            .to_string();
        assert!(err.contains("read"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn host_port_splitting_has_no_surprises() {
        assert_eq!(
            split_host_port("db.lan:5000"),
            (Some("db.lan".to_string()), Some(5000))
        );
        // An empty host or an out-of-range port is not a port.
        assert_eq!(split_host_port(":5000"), (Some(":5000".to_string()), None));
        assert_eq!(
            split_host_port("db.lan:70000"),
            (Some("db.lan:70000".to_string()), None)
        );
        assert_eq!(
            split_host_port("::1"),
            (Some("::1".to_string()), None),
            "a bare address is not host:port"
        );
        assert_eq!(split_host_port(""), (Some(String::new()), None));
    }

    #[test]
    fn global_flags_parse_everywhere() {
        let cli = Cli::parse_from([
            "tinydb-cli",
            "--insecure",
            "--no-save",
            "--json",
            "--user",
            "alice",
            "read",
            "--db",
            "shop",
        ]);
        assert!(cli.insecure && cli.no_save && cli.json);
        assert_eq!(cli.user.as_deref(), Some("alice"));
        assert!(matches!(cli.command, Command::Read(_)));

        // `global = true` means the flags are accepted after the subcommand too.
        let cli = Cli::parse_from(["tinydb-cli", "stats", "--json"]);
        assert!(cli.json);
        assert!(matches!(cli.command, Command::Stats));

        assert!(
            Cli::try_parse_from(["tinydb-cli"]).is_err(),
            "a command is required"
        );
        assert!(
            Cli::try_parse_from(["tinydb-cli", "read"]).is_err(),
            "--db is mandatory"
        );
    }

    #[test]
    fn query_and_user_subcommands_parse() {
        let cli = Cli::parse_from([
            "tinydb-cli",
            "write",
            "--db",
            "shop",
            "--sql",
            "INSERT INTO t VALUES(?1)",
            "--param",
            "42",
            "--param",
            "\"x\"",
        ]);
        let Command::Write(q) = cli.command else {
            panic!("expected the write command");
        };
        assert_eq!(q.db, "shop");
        assert_eq!(q.params.len(), 2);

        let cli = Cli::parse_from(["tinydb-cli", "users", "add", "bob"]);
        let Command::Users(u) = cli.command else {
            panic!("expected the users command");
        };
        let UsersCommand::Add(a) = u.command else {
            panic!("expected `users add`");
        };
        // Standard is the safe default: an admin must say so.
        assert_eq!(a.role, "Standard");
        assert_eq!(a.username, "bob");
        assert!(a.new_password.is_none());

        let cli = Cli::parse_from([
            "tinydb-cli",
            "server",
            "add",
            "prod",
            "--host",
            "db.lan:5000",
            "--user",
            "alice",
            "--insecure",
        ]);
        let Command::Server(s) = cli.command else {
            panic!("expected the server command");
        };
        let ServerCommand::Add(a) = s.command else {
            panic!("expected `server add`");
        };
        assert_eq!(a.name, "prod");
        assert_eq!(a.host.as_deref(), Some("db.lan:5000"));
        assert!(a.insecure);

        let cli = Cli::parse_from(["tinydb-cli", "db", "drop", "shop"]);
        let Command::Db(d) = cli.command else {
            panic!("expected the db command");
        };
        assert!(
            matches!(d.command, DbCommand::Drop { ref database, yes: false } if database == "shop"),
            "dropping needs an explicit confirmation"
        );
    }
}
