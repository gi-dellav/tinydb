//! Flags, environment and the `tinydb-cli` server store folded into one
//! connect plan.
//!
//! Nothing here prompts or writes: an MCP server has no TTY (its stdin is the
//! protocol) and the `tinydb-cli` binary stays the only writer of the store.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use clap::Parser;
use tinydb_client_lib::pinned::{self, PinnedCert};
use tinydb_client_lib::store::{DEFAULT_PORT, Store};

use crate::auth::{Auth, Tokens};
use crate::session::Identity;

#[derive(Debug, Parser)]
#[command(
    name = "tinydb-mcp",
    version,
    about = "Model Context Protocol server for tinydb",
    long_about = "Exposes a tinydb server over MCP.\n\n\
        Credentials come from `--server NAME` (a server saved by `tinydb-cli server \
        add`), from `TINYDB_USER`/`TINYDB_PASS`, or from the flags below. Nothing is \
        ever prompted for or saved."
)]
pub struct Args {
    /// Saved tinydb server to connect to (or env TINYDB_SERVER).
    #[arg(long, env = "TINYDB_SERVER")]
    pub server: Option<String>,

    /// tinydb host, or host:port (defaults to 127.0.0.1).
    #[arg(long, env = "TINYDB_HOST")]
    pub host: Option<String>,

    /// tinydb port (defaults to the saved one, else 4777).
    #[arg(long, env = "TINYDB_PORT")]
    pub port: Option<u16>,

    /// tinydb username. Not used with --http: credentials then come from the
    /// request's Authorization header.
    #[arg(long, env = "TINYDB_USER")]
    pub user: Option<String>,

    /// tinydb password (or env TINYDB_PASS). Visible in `ps`; prefer the store
    /// or --password-file.
    #[arg(long, env = "TINYDB_PASS", hide_env_values = true)]
    pub password: Option<String>,

    /// Read the password from the first line of this file (0600).
    #[arg(long, value_name = "PATH")]
    pub password_file: Option<PathBuf>,

    /// Pin the certificate in this PEM file instead of the saved one.
    #[arg(long, value_name = "PATH")]
    pub trust_cert: Option<PathBuf>,

    /// Fetch and pin the certificate the server presents (trust on first use,
    /// this process only: this server never writes the store).
    #[arg(long)]
    pub fetch_cert: bool,

    /// Expected fingerprint for --fetch-cert, e.g. the `sha256:...` line the
    /// tinydb server prints at startup.
    #[arg(long)]
    pub fingerprint: Option<String>,

    /// Skip certificate verification (testing only).
    #[arg(long)]
    pub insecure: bool,

    /// Refuse every write tool. Guardrail, not a security boundary: use a
    /// Standard tinydb account for real isolation.
    #[arg(long)]
    pub read_only: bool,

    /// Expose `create_database`, `drop_database` and the backup tools. Requires
    /// an Admin tinydb account; with a Standard account they fail with the
    /// server's refusal.
    #[arg(long)]
    pub allow_admin: bool,

    /// Refuse every backup tool: listing, creating, restoring and deleting.
    /// Writes stay available.
    #[arg(long)]
    pub no_backup: bool,

    /// Keep writes and backup listing/creation, but refuse the two calls that
    /// cannot be undone: `restore_database` and `delete_backup`.
    #[arg(long)]
    pub no_destructive: bool,

    /// Maximum rows returned by one query.
    #[arg(long, default_value_t = 200, value_name = "N")]
    pub max_rows: usize,

    /// Maximum statements in one `write_batch`.
    #[arg(long, default_value_t = 100, value_name = "N")]
    pub max_batch: usize,

    /// Distinct callers whose tinydb session is kept alive at once.
    #[arg(long, default_value_t = 32, value_name = "N")]
    pub max_sessions: usize,

    /// Timeout for read requests, ms (at least 1; 0 would fail every call).
    #[arg(long, default_value_t = 30_000, value_name = "MS")]
    pub timeout_read_ms: u64,

    /// Timeout for write requests, ms (at least 1; 0 would fail every call).
    #[arg(long, default_value_t = 10_000, value_name = "MS")]
    pub timeout_write_ms: u64,

    /// How callers prove who they are (or env TINYDB_AUTH).
    #[arg(long, value_enum, env = "TINYDB_AUTH", default_value_t = AuthMode::Password)]
    pub auth: AuthMode,

    /// The 0600 JSON file listing per-client tokens (needs --auth token):
    /// `{"tokens": {"<token>": "<saved server>"}}`. Each token names a server
    /// saved with `tinydb-cli server add`, so no password is ever written here.
    #[arg(long, value_name = "PATH")]
    pub token_file: Option<PathBuf>,

    /// The token this stdio process acts as (or env TINYDB_TOKEN). Not used
    /// with --http, which reads one per request.
    #[arg(long, env = "TINYDB_TOKEN", hide_env_values = true)]
    pub token: Option<String>,

    /// Serve streamable HTTP on ADDR (e.g. 127.0.0.1:8765) instead of stdio.
    /// Lets one process serve several users: each request carries its own
    /// `Authorization` header.
    #[arg(long, value_name = "ADDR")]
    pub http: Option<String>,

    /// The address clients reach this server at, e.g. https://mcp.example.com.
    /// Required to bind a non-loopback ADDR; it becomes the only accepted
    /// `Host` (and `Origin`) and appears in the 401 challenge.
    #[arg(long, value_name = "URL")]
    pub public_url: Option<String>,
}

/// Which credential an `Authorization` header carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum AuthMode {
    /// `Bearer USER:PASSWORD`, forwarded to tinydb per request.
    Password,
    /// `Bearer <token>`, resolved to a server saved by `tinydb-cli`.
    Token,
}

/// Where the MCP server talks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Transport {
    Stdio,
    Http(String),
}

#[derive(Debug, Clone)]
pub struct Target {
    pub host: String,
    pub port: u16,
    pub tls: Arc<rustls::ClientConfig>,
    /// The single identity used in stdio mode. `None` means "take it from each
    /// request", which is what `--http` does.
    pub credentials: Option<Identity>,
    /// Number of distinct users remembered before sessions are dropped.
    pub max_sessions: usize,
}

/// Safety gates. All of them are guardrails layered on top of the real
/// boundary, the tinydb account's role.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Gates {
    /// Refuse every write tool.
    pub read_only: bool,
    /// Expose the admin-only tools: database lifecycle and backups.
    pub allow_admin: bool,
    /// Refuse every backup tool.
    pub no_backup: bool,
    /// Refuse `restore_database` and `delete_backup`, which cannot be undone.
    pub no_destructive: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    pub max_rows: usize,
    pub max_batch: usize,
    pub read_timeout: Duration,
    pub write_timeout: Duration,
}

#[derive(Debug, Clone)]
pub struct Config {
    pub target: Target,
    pub gates: Gates,
    pub limits: Limits,
    pub auth: Auth,
    /// Set when clients reach this server at a name other than loopback.
    pub public_url: Option<PublicUrl>,
}

/// Where clients reach this server, when it is not purely loopback.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicUrl {
    /// `https://mcp.example.com` — the only browser `Origin` accepted.
    pub origin: String,
    /// `mcp.example.com[:port]` — the only `Host` accepted.
    pub host: String,
}

impl PublicUrl {
    fn parse(raw: &str) -> anyhow::Result<Self> {
        let raw = raw.trim().trim_end_matches('/');
        let (scheme, rest) = raw.split_once("://").ok_or_else(|| {
            anyhow::anyhow!("--public-url needs a scheme, e.g. https://mcp.example.com")
        })?;
        let scheme = scheme.to_ascii_lowercase();
        if scheme != "http" && scheme != "https" {
            anyhow::bail!("--public-url scheme must be http or https, got '{scheme}'");
        }
        let host = rest.split('/').next().unwrap_or(rest).to_ascii_lowercase();
        if host.is_empty() {
            anyhow::bail!("--public-url has no host: e.g. https://mcp.example.com");
        }
        Ok(Self {
            origin: format!("{scheme}://{host}"),
            host,
        })
    }
}

/// Would this bind address be reachable from another machine?
fn bind_is_loopback(addr: &str) -> bool {
    if let Ok(sock) = addr.parse::<std::net::SocketAddr>() {
        return sock.ip().is_loopback();
    }
    let host = addr.rsplit_once(':').map(|(h, _)| h).unwrap_or(addr);
    host.eq_ignore_ascii_case("localhost")
}

impl Config {
    pub async fn resolve(args: Args) -> anyhow::Result<(Config, Transport)> {
        if args.read_only && args.allow_admin {
            anyhow::bail!(
                "--read-only and --allow-admin contradict each other: \
                 the admin tools only exist to modify databases"
            );
        }
        if args.max_rows == 0 {
            anyhow::bail!("--max-rows must be at least 1");
        }
        if args.max_batch == 0 {
            anyhow::bail!("--max-batch must be at least 1");
        }
        if args.max_sessions == 0 {
            anyhow::bail!("--max-sessions must be at least 1");
        }
        // A zero timeout is a deadline that has already passed: every call
        // would answer "did not answer within 0ms" instead of meaning "no
        // limit", so it is refused rather than silently accepted.
        if args.timeout_read_ms == 0 {
            anyhow::bail!("--timeout-read-ms must be at least 1");
        }
        if args.timeout_write_ms == 0 {
            anyhow::bail!("--timeout-write-ms must be at least 1");
        }
        // These two only narrow the admin tools, so without --allow-admin they
        // cover tools that are already refused: say so instead of letting the
        // operator believe a gate is doing something.
        if args.no_destructive && !args.allow_admin {
            eprintln!(
                "warning: --no-destructive has no effect without --allow-admin: \
                 restore_database and delete_backup are already disabled"
            );
        } else if args.no_backup && !args.allow_admin {
            eprintln!(
                "warning: --no-backup has no effect without --allow-admin: \
                 every backup tool is already disabled"
            );
        }
        let transport = match &args.http {
            Some(addr) => Transport::Http(addr.clone()),
            None => Transport::Stdio,
        };
        let public_url = match &args.public_url {
            Some(raw) => Some(PublicUrl::parse(raw)?),
            None => None,
        };
        // Loopback needs nothing extra. Anything else is reachable from the
        // network, so it must say which name it answers to.
        if let Transport::Http(addr) = &transport
            && public_url.is_none()
            && !bind_is_loopback(addr)
        {
            anyhow::bail!(
                "--http {addr} is reachable from other machines: also pass \
                 --public-url https://HOST so only that Host is accepted, and \
                 terminate TLS in front of it (the Authorization header is a \
                 credential)"
            );
        }

        // Every request over HTTP carries its credential in the `Authorization`
        // header, so a public URL that is not https means the password (in
        // `--auth password` mode, the tinydb password itself) travels in
        // cleartext to a machine reachable from the network. Only a loopback
        // bind may skip TLS.
        if let (Some(url), Transport::Http(addr)) = (&public_url, &transport)
            && !url.origin.starts_with("https://")
            && !bind_is_loopback(addr)
        {
            anyhow::bail!(
                "--public-url {} is not https, so the Authorization header would travel \
                 in cleartext to a host other than loopback: terminate TLS in front and \
                 pass the https URL instead",
                url.origin
            );
        }

        if args.token.is_some() && args.http.is_some() {
            anyhow::bail!(
                "--token is not used with --http: every request carries its own \
                 `Authorization: Bearer <token>`"
            );
        }
        let tokens = match (args.auth, &args.token_file) {
            (AuthMode::Token, Some(path)) => {
                // Over stdio the token names the whole target, so nothing may
                // override part of it: honouring `--host`, `--trust-cert` or
                // `--user` on top would send the saved password to a server
                // (or past a certificate) the token never named.
                if args.http.is_none() {
                    if args.server.is_some() {
                        anyhow::bail!(
                            "--server and --auth token name the same thing: a token already \
                             selects a server saved with `tinydb-cli server add`"
                        );
                    }
                    let overrides = token_overrides(&args);
                    if !overrides.is_empty() {
                        anyhow::bail!(
                            "{} cannot be combined with --auth token: the token already \
                             selects the saved server (host, port, certificate and identity), \
                             and overriding part of it would send that password somewhere \
                             the token did not name",
                            overrides.join(", ")
                        );
                    }
                }
                Some(Arc::new(Tokens::load(path)?))
            }
            (AuthMode::Token, None) => anyhow::bail!(
                "--auth token needs --token-file PATH: a 0600 JSON file shaped \
                 `{{\"tokens\": {{\"<token>\": \"<saved server>\"}}}}`"
            ),
            (AuthMode::Password, Some(path)) => {
                anyhow::bail!("{} is only read with --auth token", path.display())
            }
            (AuthMode::Password, None) => {
                if args.token.is_some() {
                    anyhow::bail!(
                        "--token is only used with --auth token: a token names a server \
                         saved by `tinydb-cli server add`"
                    );
                }
                None
            }
        };

        // In token mode the token names the saved server, so it also decides
        // the host, the pinned certificate and the identity: the process needs
        // no `--server` and no password.
        let token_entry = match (&tokens, args.http.is_some()) {
            // Over HTTP the token arrives per request, so there is no fixed one.
            (Some(_), true) => None,
            (Some(tokens), false) => {
                let raw = args.token.clone().ok_or_else(|| {
                    anyhow::anyhow!(
                        "--auth token over stdio needs --token (or TINYDB_TOKEN): a stdio \
                         server is one client and has no per-request channel"
                    )
                })?;
                Some(tokens.entry(&raw).ok_or_else(|| {
                    anyhow::anyhow!(
                        "unknown token: it is not listed in {}",
                        args.token_file
                            .as_ref()
                            .map(|p| p.display().to_string())
                            .unwrap_or_default()
                    )
                })?)
            }
            (None, _) => None,
        };
        // A saved profile is the only place credentials can live without
        // showing up in a process listing or a config file.
        let saved = match token_entry
            .as_ref()
            .map(|e| e.profile.clone())
            .or_else(|| args.server.clone())
        {
            Some(name) => Some(saved_profile(&name)?),
            None => None,
        };

        let (flag_host, flag_port) = match args.host.as_deref() {
            Some(h) => split_host_port(h),
            None => (None, None),
        };
        let host = flag_host
            .or_else(|| saved.as_ref().map(|p| p.host.clone()))
            .unwrap_or_else(|| "127.0.0.1".to_string());
        let port = args
            .port
            .or(flag_port)
            .or_else(|| saved.as_ref().map(|p| p.port))
            .unwrap_or(DEFAULT_PORT);

        let tls = Arc::new(
            resolve_tls(
                &args,
                &host,
                port,
                saved.as_ref().and_then(|p| p.cert_pem.clone()),
            )
            .await?,
        );

        let credentials = if args.http.is_some() {
            if args.user.is_some() || args.password.is_some() || args.password_file.is_some() {
                anyhow::bail!(
                    "--user/--password are not used with --http: each request carries \
                     its own `Authorization` header"
                );
            }
            None
        } else if let Some(entry) = &token_entry {
            Some(entry.identity.clone())
        } else {
            let user = args
                .user
                .clone()
                .or_else(|| saved.as_ref().and_then(|p| p.user.clone()))
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "no username: pass --user, set TINYDB_USER, or use \
                         --server NAME for a server saved with `tinydb-cli server add`"
                    )
                })?;
            let password = match (&args.password, &args.password_file) {
                (Some(_), Some(_)) => {
                    anyhow::bail!("pass --password or --password-file, not both")
                }
                (Some(p), None) => p.clone(),
                (None, Some(path)) => read_password_file(path)?,
                (None, None) => {
                    saved
                        .as_ref()
                        .and_then(|p| p.password.clone())
                        .ok_or_else(|| {
                            anyhow::anyhow!(
                                "no password for '{user}': set TINYDB_PASS, pass \
                             --password-file, or use --server NAME"
                            )
                        })?
                }
            };
            Some(Identity { user, password })
        };

        Ok((
            Config {
                target: Target {
                    host,
                    port,
                    tls,
                    credentials,
                    max_sessions: args.max_sessions,
                },
                gates: Gates {
                    read_only: args.read_only,
                    allow_admin: args.allow_admin,
                    no_backup: args.no_backup,
                    no_destructive: args.no_destructive,
                },
                limits: Limits {
                    max_rows: args.max_rows,
                    max_batch: args.max_batch,
                    read_timeout: Duration::from_millis(args.timeout_read_ms),
                    write_timeout: Duration::from_millis(args.timeout_write_ms),
                },
                auth: match &tokens {
                    Some(tokens) => Auth::Token(tokens.clone()),
                    None => Auth::Password,
                },
                public_url,
            },
            transport,
        ))
    }
}

/// Flags that would override part of the server a `--token` already names.
fn token_overrides(args: &Args) -> Vec<&'static str> {
    [
        ("--user", args.user.is_some()),
        ("--password", args.password.is_some()),
        ("--password-file", args.password_file.is_some()),
        ("--host", args.host.is_some()),
        ("--port", args.port.is_some()),
        ("--trust-cert", args.trust_cert.is_some()),
        ("--fetch-cert", args.fetch_cert),
        ("--fingerprint", args.fingerprint.is_some()),
        ("--insecure", args.insecure),
    ]
    .into_iter()
    .filter_map(|(flag, set)| set.then_some(flag))
    .collect()
}

/// The same certificate precedence `tinydb-cli` uses, minus the store write.
/// `host`/`port` are the already-resolved target, so `--fetch-cert` talks to
/// the same server a saved `--server` profile points at.
async fn resolve_tls(
    args: &Args,
    host: &str,
    port: u16,
    saved_pem: Option<String>,
) -> anyhow::Result<rustls::ClientConfig> {
    if args.insecure {
        eprintln!("warning: --insecure skips certificate verification; testing only");
        return Ok(pinned::insecure_config());
    }
    let pem = if let Some(path) = &args.trust_cert {
        read_pem_file(path)?
    } else if let Some(pem) = saved_pem {
        pem
    } else if args.fetch_cert || args.fingerprint.is_some() {
        let der = pinned::fetch_cert(host, port)
            .await
            .context("fetch certificate")?;
        let fingerprint = pinned::fingerprint(&der);
        check_fingerprint(args.fingerprint.as_deref(), &fingerprint)?;
        eprintln!("pinned {fingerprint} for this process only");
        pinned::der_to_pem(&der)
    } else if let Some(path) = default_cert_path().filter(|p| p.exists()) {
        read_pem_file(&path)?
    } else {
        anyhow::bail!(
            "no pinned certificate for the tinydb server\n  \
             run `tinydb-cli server add NAME --host HOST:PORT` and start this \
             server with --server NAME, or pass --trust-cert / --fetch-cert \
             --fingerprint sha256:..."
        )
    };
    Ok(PinnedCert::from_bytes(pem.as_bytes())?.client_config())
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

fn saved_profile(name: &str) -> anyhow::Result<tinydb_client_lib::store::Profile> {
    let Some(profile) = Store::open().get(name)? else {
        anyhow::bail!(
            "unknown server '{name}' (see `tinydb-cli server list`; \
             add it with `tinydb-cli server add {name} --host HOST:PORT`)"
        );
    };
    Ok(profile)
}

fn read_pem_file(path: &std::path::Path) -> anyhow::Result<String> {
    let text = std::fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
    if !text.contains("BEGIN CERTIFICATE") {
        anyhow::bail!("{} does not contain a PEM certificate", path.display());
    }
    Ok(text)
}

fn read_password_file(path: &std::path::Path) -> anyhow::Result<String> {
    // The file holds a credential: the same rule as the token file, refused
    // rather than silently accepted.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(path)
            .with_context(|| format!("stat {}", path.display()))?
            .permissions()
            .mode()
            & 0o777;
        if mode & 0o077 != 0 {
            anyhow::bail!(
                "{} is readable by other users (mode {mode:o}): run `chmod 600 {}`",
                path.display(),
                path.display()
            );
        }
    }
    let text = std::fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
    let password = text
        .lines()
        .next()
        .unwrap_or_default()
        .trim_end_matches('\r');
    if password.is_empty() {
        anyhow::bail!("{} is empty", path.display());
    }
    Ok(password.to_string())
}

fn default_cert_path() -> Option<PathBuf> {
    let root = match std::env::var("TINYDB_ROOT") {
        Ok(r) => PathBuf::from(r),
        Err(_) => dirs_home()?.join(".tinydb"),
    };
    Some(root.join("certs").join("cert.pem"))
}

fn dirs_home() -> Option<PathBuf> {
    std::env::var_os("HOME").map(PathBuf::from)
}

/// Compare an out-of-band fingerprint with the fetched one. Accepts
/// `sha256:<hex>` as well as bare (colon-separated) hex.
fn check_fingerprint(expected: Option<&str>, actual: &str) -> anyhow::Result<()> {
    // See `tinydb-cli`: pinning whatever answers the first connection pins
    // the relay too, so a fetch needs a fingerprint known beforehand.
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
        anyhow::bail!(
            "certificate fingerprint mismatch:\n  expected sha256:{want}\n  got      sha256:{got}"
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_host_and_port() {
        assert_eq!(
            split_host_port("db.lan:4777"),
            (Some("db.lan".into()), Some(4777))
        );
        assert_eq!(split_host_port("db.lan"), (Some("db.lan".into()), None));
        // A colon that is not a port stays part of the name.
        assert_eq!(
            split_host_port("db.lan:3306/x"),
            (Some("db.lan:3306/x".into()), None)
        );
    }

    #[test]
    fn fingerprint_comparison_accepts_both_spellings() {
        let der = b"not really a certificate";
        let actual = pinned::fingerprint(der);
        assert!(check_fingerprint(None, &actual).is_err());
        assert!(check_fingerprint(Some(&actual), &actual).is_ok());
        let with_prefix = format!("sha256:{}", actual.trim_start_matches("sha256:"));
        assert!(check_fingerprint(Some(&with_prefix), &actual).is_ok());
        // Upper case is still the same fingerprint.
        let upper = format!(
            "sha256:{}",
            actual.trim_start_matches("sha256:").to_uppercase()
        );
        assert!(check_fingerprint(Some(&upper), &actual).is_ok());
        let err = check_fingerprint(Some("sha256:00"), &actual).unwrap_err();
        assert!(err.to_string().contains("mismatch"), "{err}");
    }

    /// Base args that need no network: `--insecure` plus a full identity.
    fn base() -> Args {
        Args::parse_from([
            "tinydb-mcp",
            "--insecure",
            "--user",
            "alice",
            "--password",
            "pw",
        ])
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "tinydb-mcp-{tag}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// A port nothing listens on: bind one, then let it go.
    fn closed_port() -> u16 {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().port()
    }

    #[tokio::test]
    async fn read_only_and_allow_admin_are_contradictory() {
        let mut a = base();
        a.read_only = true;
        a.allow_admin = true;
        let err = Config::resolve(a).await.unwrap_err().to_string();
        assert!(err.contains("contradict"), "{err}");

        let mut a = base();
        a.read_only = true;
        assert!(
            Config::resolve(a).await.is_ok(),
            "--read-only alone is fine"
        );
        let mut a = base();
        a.allow_admin = true;
        assert!(
            Config::resolve(a).await.is_ok(),
            "--allow-admin alone is fine"
        );
    }

    #[tokio::test]
    async fn zero_limits_are_refused() {
        let mut a = base();
        a.max_rows = 0;
        let err = Config::resolve(a).await.unwrap_err().to_string();
        assert!(err.contains("--max-rows must be at least 1"), "{err}");

        let mut a = base();
        a.max_batch = 0;
        let err = Config::resolve(a).await.unwrap_err().to_string();
        assert!(err.contains("--max-batch must be at least 1"), "{err}");
    }

    #[tokio::test]
    async fn zero_timeouts_are_refused_because_they_would_fail_every_call() {
        let mut a = base();
        a.timeout_read_ms = 0;
        let err = Config::resolve(a).await.unwrap_err().to_string();
        assert!(
            err.contains("--timeout-read-ms must be at least 1"),
            "{err}"
        );

        let mut a = base();
        a.timeout_write_ms = 0;
        let err = Config::resolve(a).await.unwrap_err().to_string();
        assert!(
            err.contains("--timeout-write-ms must be at least 1"),
            "{err}"
        );
    }

    #[tokio::test]
    async fn max_sessions_is_carried_and_zero_is_refused() {
        let mut a = base();
        a.max_sessions = 0;
        let err = Config::resolve(a).await.unwrap_err().to_string();
        assert!(err.contains("--max-sessions must be at least 1"), "{err}");

        let mut a = base();
        a.max_sessions = 7;
        let (cfg, _) = Config::resolve(a).await.unwrap();
        assert_eq!(cfg.target.max_sessions, 7);

        let (cfg, _) = Config::resolve(base()).await.unwrap();
        assert_eq!(cfg.target.max_sessions, 32, "the default");
    }

    /// A stdio token names the whole server, so every flag that would send the
    /// saved password somewhere else is refused rather than ignored.
    #[tokio::test]
    async fn a_stdio_token_refuses_every_flag_that_overrides_the_named_server() {
        type SetFlag = fn(&mut Args);
        let cases: [(&str, SetFlag); 10] = [
            ("--server", |a| a.server = Some("prod".into())),
            ("--user", |a| a.user = Some("bob".into())),
            ("--password", |a| a.password = Some("pw".into())),
            ("--password-file", |a| {
                a.password_file = Some(PathBuf::from("/tmp/pw"))
            }),
            ("--host", |a| a.host = Some("10.0.0.9".into())),
            ("--port", |a| a.port = Some(1)),
            ("--trust-cert", |a| {
                a.trust_cert = Some(PathBuf::from("/tmp/cert.pem"))
            }),
            ("--fetch-cert", |a| a.fetch_cert = true),
            ("--fingerprint", |a| {
                a.fingerprint = Some("sha256:00".into())
            }),
            ("--insecure", |a| a.insecure = true),
        ];
        for (flag, set) in cases {
            let mut a = Args::parse_from([
                "tinydb-mcp",
                "--auth",
                "token",
                "--token-file",
                "/tmp/nowhere.json",
                "--token",
                "tok",
            ]);
            set(&mut a);
            let err = format!("{:#}", Config::resolve(a).await.unwrap_err());
            if flag == "--server" {
                assert!(err.contains("name the same thing"), "{flag}: {err}");
            } else {
                assert!(
                    err.contains("cannot be combined with --auth token"),
                    "{flag}: {err}"
                );
                assert!(err.contains(flag), "{flag}: {err}");
            }
        }
    }

    /// Over HTTP the token arrives per request, so `--host`/`--insecure` are
    /// still how the process names its one tinydb server.
    #[tokio::test]
    async fn a_http_token_still_takes_the_target_flags() {
        let a = Args::parse_from([
            "tinydb-mcp",
            "--insecure",
            "--http",
            "127.0.0.1:8765",
            "--auth",
            "token",
            "--token-file",
            "/tmp/nowhere.json",
            "--host",
            "db.lan",
        ]);
        let err = format!("{:#}", Config::resolve(a).await.unwrap_err());
        assert!(!err.contains("cannot be combined"), "{err}");
        assert!(
            err.contains("nowhere.json"),
            "it got as far as the file: {err}"
        );
    }

    #[tokio::test]
    async fn password_and_password_file_are_exclusive() {
        let mut a = base();
        a.password_file = Some(PathBuf::from("/nonexistent/pw"));
        let err = Config::resolve(a).await.unwrap_err().to_string();
        assert!(err.contains("not both"), "{err}");
    }

    #[tokio::test]
    async fn a_trusted_certificate_is_pinned_and_wins_over_the_host_flag_split() {
        let dir = temp_dir("trust-cert");
        let path = dir.join("cert.pem");
        std::fs::write(
            &path,
            "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
        )
        .unwrap();

        let mut a = base();
        a.insecure = false;
        a.trust_cert = Some(path.clone());
        a.host = Some("db.lan:5000".into());
        let (cfg, _) = Config::resolve(a).await.unwrap();
        assert_eq!(cfg.target.host, "db.lan");
        assert_eq!(cfg.target.port, 5000);
        assert_eq!(
            cfg.target.credentials,
            Some(super::Identity {
                user: "alice".into(),
                password: "pw".into()
            })
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn an_unsplit_host_keeps_the_default_port() {
        let dir = temp_dir("host-only");
        let path = dir.join("cert.pem");
        std::fs::write(
            &path,
            "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
        )
        .unwrap();
        let mut a = base();
        a.insecure = false;
        a.trust_cert = Some(path);
        a.host = Some("db.lan".into());
        let (cfg, _) = Config::resolve(a).await.unwrap();
        assert_eq!(cfg.target.host, "db.lan");
        assert_eq!(cfg.target.port, DEFAULT_PORT);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn a_cert_file_that_is_not_a_pem_is_refused() {
        let dir = temp_dir("bad-pem");
        let path = dir.join("cert.pem");
        std::fs::write(&path, "openssl output I forgot to convert\n").unwrap();
        let mut a = base();
        a.insecure = false;
        a.trust_cert = Some(path);
        let err = Config::resolve(a).await.unwrap_err().to_string();
        assert!(err.contains("does not contain a PEM certificate"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn fetching_a_certificate_from_a_dead_server_names_the_step() {
        let mut a = base();
        a.insecure = false;
        a.port = Some(closed_port());
        a.fetch_cert = true;
        let err = Config::resolve(a).await.unwrap_err().to_string();
        assert!(err.contains("fetch certificate"), "{err}");
    }

    #[tokio::test]
    async fn the_local_server_certificate_is_the_last_resort() {
        let Some(_local) = default_cert_path().filter(|p| p.exists()) else {
            // No local server certificate on this host: `resolve` must bail
            // instead, which the binary-level test covers.
            let mut a = base();
            a.insecure = false;
            let err = Config::resolve(a).await.unwrap_err().to_string();
            assert!(err.contains("no pinned certificate"), "{err}");
            assert!(err.contains("--trust-cert"), "{err}");
            return;
        };
        let mut a = base();
        a.insecure = false;
        let (cfg, transport) = Config::resolve(a).await.unwrap();
        assert_eq!(transport, Transport::Stdio);
        assert_eq!(cfg.target.host, "127.0.0.1");
        assert_eq!(cfg.target.port, DEFAULT_PORT);
    }

    /// The same address the connection uses, so `--fetch-cert` cannot fetch
    /// from a different server than the one the process will talk to.
    #[tokio::test]
    async fn the_resolved_target_comes_from_the_flags() {
        let resolve = |extra: &[&str]| {
            let mut argv: Vec<String> = [
                "tinydb-mcp",
                "--insecure",
                "--user",
                "alice",
                "--password",
                "a-long-password",
            ]
            .iter()
            .map(|s| s.to_string())
            .collect();
            argv.extend(extra.iter().map(|s| s.to_string()));
            async move { Config::resolve(Args::parse_from(argv)).await.unwrap().0 }
        };

        let cfg = resolve(&[]).await;
        assert_eq!(
            (cfg.target.host.as_str(), cfg.target.port),
            ("127.0.0.1", DEFAULT_PORT)
        );

        let cfg = resolve(&["--host", "db.lan:5000"]).await;
        assert_eq!(
            (cfg.target.host.as_str(), cfg.target.port),
            ("db.lan", 5000)
        );

        let cfg = resolve(&["--host", "db.lan:5000", "--port", "6000"]).await;
        assert_eq!(cfg.target.port, 6000, "--port wins over the host:port tail");

        let cfg = resolve(&["--host", "db.lan:x"]).await;
        assert_eq!(
            (cfg.target.host.as_str(), cfg.target.port),
            ("db.lan:x", DEFAULT_PORT)
        );
    }

    #[test]
    fn host_port_splitting_has_no_surprises() {
        assert_eq!(split_host_port(":5000"), (Some(":5000".into()), None));
        assert_eq!(
            split_host_port("db.lan:70000"),
            (Some("db.lan:70000".into()), None)
        );
        assert_eq!(split_host_port("::1"), (Some("::1".into()), None));
        assert_eq!(split_host_port(""), (Some(String::new()), None));
        assert_eq!(
            split_host_port("127.0.0.1:1"),
            (Some("127.0.0.1".into()), Some(1))
        );
    }

    #[test]
    fn colon_separated_fingerprints_compare_equal() {
        assert!(check_fingerprint(Some("sha256:00:11:aa"), "sha256:0011aa").is_ok());
        assert!(check_fingerprint(Some(" 0011AA "), "sha256:0011aa").is_ok());
    }

    #[test]
    fn the_password_file_uses_the_first_line_only() {
        let dir = temp_dir("crlf-pw");
        let path = dir.join("pw");
        std::fs::write(&path, "s3cret\r\nignored\n").unwrap();
        // Owner-only: anything other users can read is refused.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
            let err = read_password_file(&path).unwrap_err().to_string();
            assert!(err.contains("readable by other users"), "{err}");
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        assert_eq!(read_password_file(&path).unwrap(), "s3cret");

        let path = dir.join("empty");
        std::fs::write(&path, "\n\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let err = read_password_file(&path).unwrap_err().to_string();
        assert!(err.contains("is empty"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_default_cert_path_lives_under_the_root() {
        let Some(path) = default_cert_path() else {
            return; // No HOME: nothing to assert.
        };
        assert!(path.ends_with("certs/cert.pem"), "{}", path.display());
    }

    #[tokio::test]
    async fn rejects_credentials_with_http_and_contradictory_gates() {
        let args = |f: fn(&mut Args)| {
            let mut a = Args::parse_from(["tinydb-mcp", "--insecure"]);
            f(&mut a);
            a
        };

        let both = args(|a| {
            a.read_only = true;
            a.allow_admin = true;
        });
        assert!(Config::resolve(both).await.is_err());

        let http_with_user = args(|a| {
            a.http = Some("127.0.0.1:8765".into());
            a.user = Some("alice".into());
        });
        let err = Config::resolve(http_with_user)
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("not used with --http"), "{err}");
    }

    #[tokio::test]
    async fn stdio_requires_a_username_and_password() {
        let mut a = Args::parse_from(["tinydb-mcp", "--insecure"]);
        a.user = None;
        a.password = None;
        let err = Config::resolve(a).await.unwrap_err().to_string();
        assert!(err.contains("no username"), "{err}");

        let mut a = Args::parse_from(["tinydb-mcp", "--insecure", "--user", "alice"]);
        a.password = None;
        let err = Config::resolve(a).await.unwrap_err().to_string();
        assert!(err.contains("no password"), "{err}");
    }

    #[tokio::test]
    async fn password_file_is_used_and_must_not_be_empty() {
        let dir = std::env::temp_dir().join(format!(
            "tinydb-mcp-pw-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("pw");
        std::fs::write(&path, "s3cret\nignored\n").unwrap();
        // The file holds a password: anything other users can read is refused.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
            let mut world_readable =
                Args::parse_from(["tinydb-mcp", "--insecure", "--user", "alice"]);
            world_readable.password = None;
            world_readable.password_file = Some(path.clone());
            let err = format!("{:#}", Config::resolve(world_readable).await.unwrap_err());
            assert!(err.contains("readable by other users"), "{err}");
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }

        let mut a = Args::parse_from(["tinydb-mcp", "--insecure", "--user", "alice"]);
        a.password = None;
        a.password_file = Some(path.clone());
        let (cfg, transport) = Config::resolve(a).await.unwrap();
        assert_eq!(transport, Transport::Stdio);
        assert_eq!(
            cfg.target.credentials,
            Some(super::Identity {
                user: "alice".into(),
                password: "s3cret".into()
            })
        );

        std::fs::write(&path, "\n").unwrap();
        let mut a = Args::parse_from(["tinydb-mcp", "--insecure", "--user", "alice"]);
        a.password = None;
        a.password_file = Some(path);
        assert!(Config::resolve(a).await.is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn http_mode_takes_no_fixed_identity() {
        let a = Args::parse_from(["tinydb-mcp", "--insecure", "--http", "127.0.0.1:8765"]);
        let (cfg, transport) = Config::resolve(a).await.unwrap();
        assert_eq!(transport, Transport::Http("127.0.0.1:8765".into()));
        assert!(cfg.target.credentials.is_none());
    }

    #[tokio::test]
    async fn token_auth_without_a_token_file_is_refused() {
        let a = Args::parse_from([
            "tinydb-mcp",
            "--insecure",
            "--user",
            "alice",
            "--password",
            "pw",
            "--auth",
            "token",
        ]);
        let err = format!("{:#}", Config::resolve(a).await.unwrap_err());
        assert!(err.contains("--auth token needs --token-file"), "{err}");
    }

    #[tokio::test]
    async fn a_token_file_or_token_outside_token_mode_is_refused() {
        let a = Args::parse_from([
            "tinydb-mcp",
            "--insecure",
            "--user",
            "alice",
            "--password",
            "pw",
            "--token-file",
            "/tmp/nowhere.json",
        ]);
        let err = format!("{:#}", Config::resolve(a).await.unwrap_err());
        assert!(err.contains("only read with --auth token"), "{err}");

        let a = Args::parse_from([
            "tinydb-mcp",
            "--insecure",
            "--user",
            "alice",
            "--password",
            "pw",
            "--token",
            "tok",
        ]);
        let err = format!("{:#}", Config::resolve(a).await.unwrap_err());
        assert!(err.contains("only used with --auth token"), "{err}");
    }

    #[tokio::test]
    async fn a_token_is_not_used_with_http() {
        let a = Args::parse_from([
            "tinydb-mcp",
            "--insecure",
            "--http",
            "127.0.0.1:8765",
            "--auth",
            "token",
            "--token-file",
            "/tmp/nowhere.json",
            "--token",
            "tok",
        ]);
        let err = format!("{:#}", Config::resolve(a).await.unwrap_err());
        assert!(err.contains("not used with --http"), "{err}");
    }

    #[tokio::test]
    async fn http_on_a_public_address_needs_a_public_url() {
        let a = Args::parse_from(["tinydb-mcp", "--insecure", "--http", "0.0.0.0:8765"]);
        let err = format!("{:#}", Config::resolve(a).await.unwrap_err());
        assert!(err.contains("--public-url"), "{err}");

        // Loopback needs nothing extra.
        let a = Args::parse_from(["tinydb-mcp", "--insecure", "--http", "[::1]:8765"]);
        let (cfg, _) = Config::resolve(a).await.unwrap();
        assert!(cfg.public_url.is_none());

        // A public URL that is not https would put the Authorization header on
        // the wire in cleartext.
        let a = Args::parse_from([
            "tinydb-mcp",
            "--insecure",
            "--http",
            "0.0.0.0:8765",
            "--public-url",
            "http://db.example.com",
        ]);
        let err = format!("{:#}", Config::resolve(a).await.unwrap_err());
        assert!(err.contains("not https"), "{err}");
        // Loopback is the exception: nothing leaves the machine.
        let a = Args::parse_from([
            "tinydb-mcp",
            "--insecure",
            "--http",
            "127.0.0.1:8765",
            "--public-url",
            "http://127.0.0.1:8765",
        ]);
        assert!(Config::resolve(a).await.is_ok());

        let a = Args::parse_from([
            "tinydb-mcp",
            "--insecure",
            "--http",
            "0.0.0.0:8765",
            "--public-url",
            "https://DB.example.com/mcp/",
        ]);
        let (cfg, transport) = Config::resolve(a).await.unwrap();
        assert_eq!(transport, Transport::Http("0.0.0.0:8765".into()));
        assert_eq!(
            cfg.public_url,
            Some(PublicUrl {
                origin: "https://db.example.com".into(),
                host: "db.example.com".into()
            })
        );
    }

    #[test]
    fn public_urls_need_a_web_scheme_and_a_host() {
        assert_eq!(
            PublicUrl::parse("https://db.example.com:8443/").unwrap(),
            PublicUrl {
                origin: "https://db.example.com:8443".into(),
                host: "db.example.com:8443".into()
            }
        );
        for bad in ["db.example.com", "ftp://db.example.com", "https://"] {
            assert!(PublicUrl::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn only_loopback_binds_are_unremarkable() {
        assert!(bind_is_loopback("127.0.0.1:8765"));
        assert!(bind_is_loopback("127.0.0.5:8765"));
        assert!(bind_is_loopback("[::1]:8765"));
        assert!(bind_is_loopback("localhost:8765"));
        assert!(!bind_is_loopback("0.0.0.0:8765"));
        assert!(!bind_is_loopback("[::]:8765"));
        assert!(!bind_is_loopback("db.lan:8765"));
    }

    #[tokio::test]
    async fn limits_and_gates_are_carried_through() {
        let a = Args::parse_from([
            "tinydb-mcp",
            "--insecure",
            "--user",
            "alice",
            "--password",
            "pw",
            "--read-only",
            "--no-backup",
            "--max-rows",
            "5",
            "--max-batch",
            "3",
        ]);
        let (cfg, _) = Config::resolve(a).await.unwrap();
        assert!(cfg.gates.read_only);
        assert!(!cfg.gates.allow_admin);
        assert!(cfg.gates.no_backup);
        assert!(!cfg.gates.no_destructive, "not passed, so backups stay");
        assert_eq!(cfg.limits.max_rows, 5);
        assert_eq!(cfg.limits.max_batch, 3);
    }

    #[tokio::test]
    async fn no_destructive_keeps_writes_and_backups() {
        let a = Args::parse_from([
            "tinydb-mcp",
            "--insecure",
            "--user",
            "alice",
            "--password",
            "pw",
            "--allow-admin",
            "--no-destructive",
        ]);
        let (cfg, _) = Config::resolve(a).await.unwrap();
        assert!(cfg.gates.allow_admin);
        assert!(cfg.gates.no_destructive);
        assert!(!cfg.gates.no_backup, "backups themselves stay available");
        assert!(!cfg.gates.read_only);
    }
}
