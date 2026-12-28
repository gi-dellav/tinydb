//! Server entry point: banner, flags, wiring, signals.

#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::sync::Arc;

#[cfg(feature = "backup")]
use tinydb::backup::BackupStore;
use tinydb::boot::{self, Overrides, num, value};
use tinydb::config::{BackupConfig, DbConfig};
use tinydb::db::{ReadPool, WriteRegistry};
use tinydb::dbadmin::DbAdmin;
use tinydb::file_config::FileConfig;
use tinydb::paths::TinyPaths;
#[cfg(feature = "backup")]
use tinydb::schedule;
use tinydb::server::{ServerState, SessionEpochs, serve};
use tinydb::stats::Stats;
use tinydb::throttle::LoginThrottle;
use tinydb::{lock, paths, tls, users};

/// Loopback by default: exposing SQLite over the network is opt-in
/// (`--host`/`[server] host`), never a default.
const DEFAULT_HOST: &str = "127.0.0.1";

const LOGO: &str = r#"
   __  _                 ____
  / /_(_)___  __  ______/ / /_
 / __/ / __ \/ / / / __  / __ \
/ /_/ / / / / /_/ / /_/ / /_/ /
\__/_/_/ /_/\__, /\__,_/_.___/
           /____/
"#;

/// `label  value` row inside the startup block.
fn kv(label: &str, value: &str) {
    println!("    {label:<15}{value}");
}

/// Two `label  value` pairs on one row, aligned in two columns.
fn kv2(l1: &str, v1: &str, l2: &str, v2: &str) {
    println!("    {l1:<15}{v1:<20}{l2:<15}{v2}");
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    print!("{LOGO}");

    let mut o = Overrides::default();
    let mut bootstrap: Option<String> = None;
    let mut reset_password: Option<String> = None;
    let mut regen_cert = false;
    let mut config_path: Option<PathBuf> = None;
    let mut no_config = false;
    let mut print_config = false;

    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--config" => config_path = Some(value(&mut args, "--config")?.into()),
            "--no-config" => no_config = true,
            "--print-config" => print_config = true,
            "--host" => o.host = Some(value(&mut args, "--host")?),
            "--port" => o.port = Some(num("--port", &value(&mut args, "--port")?)?),
            "--cert" => o.cert = Some(value(&mut args, "--cert")?),
            "--key" => o.key = Some(value(&mut args, "--key")?),
            "--regen-cert" => regen_cert = true,
            "--bootstrap-admin" => bootstrap = Some(value(&mut args, "--bootstrap-admin")?),
            "--reset-password" => {
                reset_password = Some(value(&mut args, "--reset-password")?);
            }
            "--sync-full" => o.sync_full = Some(true),
            // WAL + NORMAL: the fsync-free commit most deployments want.
            "--sync-normal" => o.sync_full = Some(false),
            "--max-rows" => o.max_rows = Some(num("--max-rows", &value(&mut args, "--max-rows")?)?),
            "--temp-store" => {
                o.temp_store_memory =
                    Some(boot::temp_store_flag(&value(&mut args, "--temp-store")?)?);
            }
            "--cache-mb" => o.cache_mb = Some(num("--cache-mb", &value(&mut args, "--cache-mb")?)?),
            "--mmap-mb" => o.mmap_mb = Some(num("--mmap-mb", &value(&mut args, "--mmap-mb")?)?),
            "--read-pool-size" => {
                let raw = value(&mut args, "--read-pool-size")?;
                o.read_pool_size = Some(num("--read-pool-size", &raw)?);
            }
            "--slow-ms" => o.slow_ms = Some(num("--slow-ms", &value(&mut args, "--slow-ms")?)?),
            "--max-conns" => {
                o.max_conns = Some(num("--max-conns", &value(&mut args, "--max-conns")?)?);
            }
            "--max-line-bytes" => {
                let raw = value(&mut args, "--max-line-bytes")?;
                o.max_line_bytes = Some(num("--max-line-bytes", &raw)?);
            }
            "--max-result-bytes" => {
                let raw = value(&mut args, "--max-result-bytes")?;
                o.max_result_bytes = Some(num("--max-result-bytes", &raw)?);
            }
            "--query-timeout-ms" => {
                let raw = value(&mut args, "--query-timeout-ms")?;
                o.query_timeout_ms = Some(num("--query-timeout-ms", &raw)?);
            }
            "-V" | "--version" => {
                println!("tinydb {}", env!("CARGO_PKG_VERSION"));
                return Ok(());
            }
            "-h" | "--help" => {
                println!("{}", boot::usage());
                return Ok(());
            }
            other => anyhow::bail!("{}\nunknown arg '{other}'", boot::usage()),
        }
    }

    let mut paths = TinyPaths::resolve()?;

    // `config.toml` sits next to `users.db`; `--config` points elsewhere,
    // `--no-config` ignores the file entirely.
    let explicit_config = config_path.is_some();
    let config_file = config_path.unwrap_or_else(|| paths.root.join("config.toml"));
    let file = if no_config {
        None
    } else {
        match FileConfig::load(&config_file)? {
            Some(file) => Some(file),
            None if explicit_config => {
                anyhow::bail!("{}: config file not found", config_file.display())
            }
            None => None,
        }
    };

    // Layered: defaults < file < flags. Each layer is validated on its own so
    // an error names where the bad value came from.
    let mut config = DbConfig::default();
    if let Some(file) = &file {
        file.apply_to(&mut config);
        config
            .validate()
            .map_err(|e| anyhow::anyhow!("{}: {e}", config_file.display()))?;
    }
    o.apply_to(&mut config);
    config
        .validate()
        .map_err(|e| anyhow::anyhow!("command line: {e}"))?;

    // Server-level settings: file first, flags win.
    let mut host = file
        .as_ref()
        .and_then(|f| f.host().map(str::to_string))
        .unwrap_or_else(|| DEFAULT_HOST.to_string());
    let mut port = file.as_ref().and_then(FileConfig::port).unwrap_or(4777);
    let mut cert_override = file.as_ref().and_then(|f| f.cert().map(str::to_string));
    let mut key_override = file.as_ref().and_then(|f| f.key().map(str::to_string));
    if let Some(h) = o.host {
        host = h;
    }
    if let Some(p) = o.port {
        port = p;
    }
    // A literal IP only: binding a DNS name would resolve at startup and could
    // silently land on a different interface than the operator meant.
    let ip: std::net::IpAddr = host.parse().map_err(|_| {
        anyhow::anyhow!(
            "invalid --host '{host}': expected an IP address (e.g. 127.0.0.1, 0.0.0.0, ::1)"
        )
    })?;
    if let Some(c) = o.cert {
        cert_override = Some(c);
    }
    if let Some(k) = o.key {
        key_override = Some(k);
    }
    if let Some(c) = cert_override {
        paths.cert_file = c.into();
    }
    if let Some(k) = key_override {
        paths.key_file = k.into();
    }

    // Snapshots are tuned only through `config.toml`: no command-line flags.
    let mut backup_cfg = BackupConfig::default();
    if let Some(file) = &file {
        file.apply_to_backup(&mut backup_cfg);
    }
    let backup_cfg = Arc::new(backup_cfg);

    // `--print-config`: dump the merged settings as a starter config.toml.
    if print_config {
        let merged = FileConfig::from_effective(
            port,
            &ip.to_string(),
            &paths.cert_file,
            &paths.key_file,
            &config,
            &backup_cfg,
        );
        print!("{}", merged.to_toml()?);
        return Ok(());
    }

    let config = Arc::new(config);
    paths.ensure_dirs()?;

    // One server per data root: drop/restore swap files under open handles, so
    // a second instance on the same directory would corrupt the first. Held
    // until this function returns.
    let _root_lock = lock::RootLock::acquire(&paths.root)?;

    // Init users.db (schema + pragmas), then close it from other accounts:
    // it stores password hashes.
    users::open_users_db(&paths.users_db, &config)?;
    paths::restrict(&paths.users_db, 0o600)?;

    // Bootstrap admin on empty users table. The generated password is held
    // back so the whole startup picture is printed in one readable block.
    // The password is `Some` only when we generated it (never echo a user-given one).
    let mut created_admin: Option<(String, Option<String>)> = None;
    if users::user_count(&paths.users_db, &config)? == 0 {
        if let Some(spec) = bootstrap {
            let (u, p) = spec
                .split_once(':')
                .ok_or_else(|| anyhow::anyhow!("--bootstrap-admin wants USER:PASS"))?;
            users::create_user_direct(&paths.users_db, &config, u, p, users::Role::Admin)?;
            created_admin = Some((u.to_string(), None));
        } else {
            let pw = users::random_password(20);
            users::create_user_direct(&paths.users_db, &config, "admin", &pw, users::Role::Admin)?;
            created_admin = Some(("admin".to_string(), Some(pw)));
        }
    }

    // `--reset-password USER:NEWPASS` is the way back in after a forgotten
    // admin password (bootstrap only fires on an empty table). It runs as the
    // server account, which already owns `users.db`.
    if let Some(spec) = reset_password {
        let (user, password) = spec
            .split_once(':')
            .ok_or_else(|| anyhow::anyhow!("--reset-password wants USER:NEWPASS"))?;
        users::set_password_direct(&paths.users_db, &config, user, password)?;
        println!();
        kv("password reset", &format!("user '{user}' updated"));
    }

    let tls_config = tls::load_or_generate(&paths, regen_cert)?;
    let acceptor = tls::acceptor(tls_config);
    let fingerprint = tls::cert_fingerprint(&paths)?;

    let paths = Arc::new(paths);
    let stats = Arc::new(Stats::default());
    let writes = WriteRegistry::new(paths.clone(), config.clone(), stats.clone());
    let reads = ReadPool::new(paths.clone(), config.clone(), stats.clone());
    let admin = DbAdmin::new(paths.clone(), config.clone(), writes.clone(), reads.clone());
    // Attached even when `[backup] enabled = false`: the store then answers
    // "disabled in config.toml" instead of pretending the build lacks support.
    #[cfg(feature = "backup")]
    let admin = admin.with_backups(Arc::new(BackupStore::new(
        paths.clone(),
        backup_cfg.clone(),
    )));
    let admin = Arc::new(admin);

    // Automatic snapshots run in-process: the root lock already guarantees one
    // server per data root, so nothing else can snapshot the same files.
    #[cfg(feature = "backup")]
    let _backup_task = schedule::spawn(admin.clone(), paths.clone(), backup_cfg.clone());

    // The secret behind the login's fake salts. Read before the port opens, so
    // a broken `<root>/auth.key` fails startup instead of every login.
    let auth_secret = Arc::new(users::load_or_create_secret(&paths.auth_key)?);

    let state = ServerState {
        writes: writes.clone(),
        reads: reads.clone(),
        admin: admin.clone(),
        paths: paths.clone(),
        stats,
        config: config.clone(),
        login_throttle: Arc::new(LoginThrottle::default()),
        auth_secret,
        users_roles: Arc::new(users::RoleReader::new(paths.users_db.clone())),
        sessions: Arc::new(SessionEpochs::default()),
    };

    // Install the stop handlers before the port opens: a SIGTERM sent the
    // moment "ready" appears must drain, not kill the process.
    let signals = stop_signals();

    let listener = tokio::net::TcpListener::bind((ip, port)).await?;
    let local = listener.local_addr()?;

    println!();
    println!("  ready — listening on {local}");
    println!();
    kv("root", &paths.root.display().to_string());
    kv("version", env!("CARGO_PKG_VERSION"));
    kv("bind", boot::bind_note(ip));
    kv(
        "config",
        &match &file {
            Some(_) => config_file.display().to_string(),
            None => "(defaults)".to_string(),
        },
    );
    let max_rows_display = if config.max_rows == 0 {
        "(not enabled)".to_string()
    } else {
        config.max_rows.to_string()
    };
    kv2("sync", config.synchronous(), "max_rows", &max_rows_display);
    kv2(
        "temp_store",
        config.temp_store(),
        "cache",
        &format!("{}MB", config.cache_mb),
    );
    kv2(
        "mmap",
        &format!("{}MB", config.mmap_mb),
        "read_pool",
        &config.read_pool_size.to_string(),
    );
    kv2(
        "slow_ms",
        &config.slow_ms.to_string(),
        "max_conns",
        &config.max_conns.to_string(),
    );
    kv2(
        "max_line",
        &format!("{}B", config.max_line_bytes),
        "read_timeout",
        &format!("{}ms", config.read_timeout_ms),
    );
    kv2(
        "write_timeout",
        &format!("{}ms", config.write_timeout_ms),
        "max_result",
        &format!("{}B", config.max_result_bytes),
    );
    #[cfg(feature = "backup")]
    kv(
        "backups",
        &if backup_cfg.enabled {
            format!(
                "on (keep {}, verify {})",
                backup_cfg.keep, backup_cfg.verify
            )
        } else {
            "off ([backup] enabled = false)".to_string()
        },
    );
    #[cfg(feature = "backup")]
    kv(
        "backup every",
        &match schedule::interval_ms(&backup_cfg) {
            None if !backup_cfg.enabled => "off (backups disabled)".to_string(),
            None => "off (manual only)".to_string(),
            Some(ms) => format!("{}s", ms / 1000),
        },
    );
    #[cfg(feature = "backup")]
    kv(
        "backup upload",
        &match &backup_cfg.upload_cmd {
            Some(cmd) => cmd.clone(),
            None => "(not configured)".to_string(),
        },
    );
    println!();
    kv("tls cert", &paths.cert_file.display().to_string());
    kv("tls sha256", &fingerprint);
    kv("", "clients pin this fingerprint on first contact:");
    kv("", "  tinydb-cli server add NAME --host HOST:PORT");
    if let Some((user, password)) = &created_admin {
        println!();
        kv("admin user", &format!("'{user}' created"));
        if let Some(password) = password {
            kv("password", password);
            kv("", "shown once — only a hash is stored, save it now");
        }
    }
    println!();
    println!("  Ctrl-C or SIGTERM to stop.");
    println!();

    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    tokio::spawn(async move {
        wait_for_signal(signals).await;
        eprintln!("\n  shutting down — draining connections...");
        let _ = shutdown_tx.send(true);
    });

    serve(listener, acceptor, state, shutdown_rx).await?;

    // Connections are drained: stop the writer threads. Each one finishes its
    // queue, runs `PRAGMA optimize`, and exits before the process returns.
    writes.shutdown();
    println!("  stopped.");
    Ok(())
}

/// The pair of stop signals: SIGINT/SIGTERM on unix, CTRL_C/CTRL_BREAK on
/// Windows.
#[cfg(unix)]
type Signals = (tokio::signal::unix::Signal, tokio::signal::unix::Signal);

/// Windows has no POSIX signals; CTRL_BREAK matters because `GenerateConsoleCtrlEvent`
/// can only target a process group with it.
#[cfg(windows)]
type Signals = (
    tokio::signal::windows::CtrlC,
    tokio::signal::windows::CtrlBreak,
);

/// Register the stop-signal handlers. Unregistered signals are fatal, and
/// `tokio` only registers them when the stream is created (not on first poll),
/// so this runs before the listener opens.
#[cfg(unix)]
fn stop_signals() -> Signals {
    use tokio::signal::unix::{SignalKind, signal};
    (
        signal(SignalKind::interrupt()).expect("install SIGINT handler"),
        signal(SignalKind::terminate()).expect("install SIGTERM handler"),
    )
}

/// On Windows both console events mean "stop": Ctrl-C typed in a console,
/// Ctrl-Break from `taskkill` or a service control request.
#[cfg(windows)]
fn stop_signals() -> Signals {
    (
        tokio::signal::windows::ctrl_c().expect("install CTRL_C handler"),
        tokio::signal::windows::ctrl_break().expect("install CTRL_BREAK handler"),
    )
}

/// Resolve on SIGINT or SIGTERM (the latter is what systemd sends).
#[cfg(unix)]
async fn wait_for_signal((mut sigint, mut sigterm): Signals) {
    tokio::select! {
        _ = sigint.recv() => {}
        _ = sigterm.recv() => {}
    }
}

/// Resolve on CTRL_C or CTRL_BREAK.
#[cfg(windows)]
async fn wait_for_signal((mut ctrl_c, mut ctrl_break): Signals) {
    tokio::select! {
        _ = ctrl_c.recv() => {}
        _ = ctrl_break.recv() => {}
    }
}
