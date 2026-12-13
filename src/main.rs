#[cfg(feature = "backup")]
mod backup;
mod config;
mod db;
mod dbadmin;
mod file_config;
mod lock;
mod paths;
mod server;
mod stats;
mod tls;
mod users;

use std::path::PathBuf;
use std::sync::Arc;

use crate::config::{BackupConfig, DbConfig};
use crate::db::{ReadPool, WriteRegistry};
use crate::dbadmin::DbAdmin;
use crate::file_config::FileConfig;
use crate::paths::TinyPaths;
use crate::server::{ServerState, serve};
use crate::stats::Stats;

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

/// Say plainly when the listener is reachable from other machines.
fn bind_note(ip: std::net::IpAddr) -> &'static str {
    match ip {
        std::net::IpAddr::V4(v4) if v4.is_loopback() => "loopback only (this machine)",
        std::net::IpAddr::V6(v6) if v6.is_loopback() => "loopback only (this machine)",
        std::net::IpAddr::V4(v4) if v4.is_unspecified() => "all interfaces — firewalled?",
        std::net::IpAddr::V6(v6) if v6.is_unspecified() => "all interfaces — firewalled?",
        _ => "one interface — firewalled?",
    }
}

/// `label  value` row inside the startup block.
fn kv(label: &str, value: &str) {
    println!("    {label:<15}{value}");
}

/// Two `label  value` pairs on one row, aligned in two columns.
fn kv2(l1: &str, v1: &str, l2: &str, v2: &str) {
    println!("    {l1:<15}{v1:<20}{l2:<15}{v2}");
}

fn usage() -> &'static str {
    "usage: tinydb [--config FILE] [--no-config] [--print-config] [--host IP] [--port PORT] [--cert FILE] [--key FILE] [--regen-cert] [--bootstrap-admin USER:PASS] [--sync-full|--sync-normal] [--max-rows N] [--temp-store memory|file] [--cache-mb N] [--mmap-mb N] [--read-pool-size N] [--slow-ms N] [--max-conns N] [--max-line-bytes N] [--max-result-bytes N] [--query-timeout-ms N]"
}

/// Command-line values. Each is `Option` so an absent flag leaves the
/// `config.toml` value in place.
#[derive(Default)]
struct Overrides {
    host: Option<String>,
    port: Option<u16>,
    cert: Option<String>,
    key: Option<String>,
    sync_full: Option<bool>,
    max_rows: Option<usize>,
    temp_store_memory: Option<bool>,
    cache_mb: Option<u64>,
    mmap_mb: Option<u64>,
    read_pool_size: Option<usize>,
    slow_ms: Option<u64>,
    max_conns: Option<usize>,
    max_line_bytes: Option<usize>,
    max_result_bytes: Option<usize>,
    query_timeout_ms: Option<u64>,
}

impl Overrides {
    /// Overlay the flags onto `cfg` (highest precedence).
    fn apply_to(&self, cfg: &mut DbConfig) {
        if let Some(v) = self.sync_full {
            cfg.sync_full = v;
        }
        if let Some(v) = self.max_rows {
            cfg.max_rows = v;
        }
        if let Some(v) = self.temp_store_memory {
            cfg.temp_store_memory = v;
        }
        if let Some(v) = self.cache_mb {
            cfg.cache_mb = v;
        }
        if let Some(v) = self.mmap_mb {
            cfg.mmap_mb = v;
        }
        if let Some(v) = self.read_pool_size {
            cfg.read_pool_size = v;
        }
        if let Some(v) = self.slow_ms {
            cfg.slow_ms = v;
        }
        if let Some(v) = self.max_conns {
            cfg.max_conns = v;
        }
        if let Some(v) = self.max_line_bytes {
            cfg.max_line_bytes = v;
        }
        if let Some(v) = self.max_result_bytes {
            cfg.max_result_bytes = v;
        }
        // One flag, both directions: reads and writes get the same budget.
        if let Some(v) = self.query_timeout_ms {
            cfg.read_timeout_ms = v;
            cfg.write_timeout_ms = v;
        }
    }
}

/// Next argument, or an error naming the flag that wanted it.
fn value(args: &mut impl Iterator<Item = String>, flag: &str) -> anyhow::Result<String> {
    args.next()
        .ok_or_else(|| anyhow::anyhow!("{}\n{flag} needs a value", usage()))
}

/// Parse a flag's value, naming the flag on failure.
fn num<T: std::str::FromStr>(flag: &str, raw: &str) -> anyhow::Result<T> {
    raw.parse()
        .map_err(|_| anyhow::anyhow!("invalid {flag} '{raw}'"))
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    print!("{LOGO}");

    let mut o = Overrides::default();
    let mut bootstrap: Option<String> = None;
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
            "--sync-full" => o.sync_full = Some(true),
            // WAL + NORMAL: the fsync-free commit most deployments want.
            "--sync-normal" => o.sync_full = Some(false),
            "--max-rows" => o.max_rows = Some(num("--max-rows", &value(&mut args, "--max-rows")?)?),
            "--temp-store" => {
                o.temp_store_memory = Some(match value(&mut args, "--temp-store")?.as_str() {
                    "memory" => true,
                    "file" => false,
                    _ => anyhow::bail!("{}\n--temp-store wants memory|file", usage()),
                });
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
            "-h" | "--help" => {
                println!("{}", usage());
                return Ok(());
            }
            other => anyhow::bail!("{}\nunknown arg '{other}'", usage()),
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
        anyhow::anyhow!("invalid --host '{host}': expected an IP address (e.g. 127.0.0.1, 0.0.0.0, ::1)")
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
    let admin = admin.with_backups(Arc::new(backup::BackupStore::new(
        paths.clone(),
        backup_cfg.clone(),
    )));
    let state = ServerState {
        writes: writes.clone(),
        reads: reads.clone(),
        admin: Arc::new(admin),
        paths: paths.clone(),
        stats,
        config: config.clone(),
    };

    // Install the stop handlers before the port opens: a SIGTERM sent the
    // moment "ready" appears must drain, not kill the process.
    #[cfg(unix)]
    let signals = stop_signals();

    let listener = tokio::net::TcpListener::bind((ip, port)).await?;
    let local = listener.local_addr()?;

    println!();
    println!("  ready — listening on {local}");
    println!();
    kv("root", &paths.root.display().to_string());
    kv("bind", bind_note(ip));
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
    kv2("temp_store", config.temp_store(), "cache", &format!("{}MB", config.cache_mb));
    kv2("mmap", &format!("{}MB", config.mmap_mb), "read_pool", &config.read_pool_size.to_string());
    kv2("slow_ms", &config.slow_ms.to_string(), "max_conns", &config.max_conns.to_string());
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
        #[cfg(unix)]
        let (sigint, sigterm) = signals;
        #[cfg(unix)]
        wait_for_signal(sigint, sigterm).await;
        #[cfg(not(unix))]
        wait_for_signal().await;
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

/// Register the stop-signal handlers. Unregistered signals are fatal, and
/// `tokio` only registers them when the stream is created (not on first poll),
/// so this runs before the listener opens.
#[cfg(unix)]
fn stop_signals() -> (tokio::signal::unix::Signal, tokio::signal::unix::Signal) {
    use tokio::signal::unix::{SignalKind, signal};
    (
        signal(SignalKind::interrupt()).expect("install SIGINT handler"),
        signal(SignalKind::terminate()).expect("install SIGTERM handler"),
    )
}

/// Resolve on SIGINT or SIGTERM (the latter is what systemd sends).
#[cfg(unix)]
async fn wait_for_signal(mut sigint: tokio::signal::unix::Signal, mut sigterm: tokio::signal::unix::Signal) {
    tokio::select! {
        _ = sigint.recv() => {}
        _ = sigterm.recv() => {}
    }
}

/// Non-unix stop path: Ctrl-C only.
#[cfg(not(unix))]
async fn wait_for_signal() {
    let _ = tokio::signal::ctrl_c().await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bind_notes_name_the_reachability() {
        let note = |ip: &str| bind_note(ip.parse().unwrap());
        assert_eq!(note("127.0.0.1"), "loopback only (this machine)");
        assert_eq!(note("127.0.0.2"), "loopback only (this machine)");
        assert_eq!(note("::1"), "loopback only (this machine)");
        assert_eq!(note("0.0.0.0"), "all interfaces — firewalled?");
        assert_eq!(note("::"), "all interfaces — firewalled?");
        assert_eq!(note("192.0.2.1"), "one interface — firewalled?");
    }

    #[test]
    fn a_flag_without_a_value_or_with_a_bad_value_is_an_error() {
        let mut empty = std::iter::empty::<String>();
        let err = value(&mut empty, "--port").unwrap_err().to_string();
        assert!(err.contains("--port needs a value"), "{err}");
        assert!(err.contains("usage: tinydb"), "{err}");

        let mut one = ["9".to_string()].into_iter();
        let raw = value(&mut one, "--port").unwrap();
        assert_eq!(num::<u16>("--port", &raw).unwrap(), 9);
        let err = num::<u16>("--port", "nope").unwrap_err().to_string();
        assert!(err.contains("invalid --port 'nope'"), "{err}");
    }

    #[test]
    fn every_override_reaches_the_config_and_none_is_required() {
        let mut cfg = DbConfig::default();
        Overrides::default().apply_to(&mut cfg);
        let untouched = DbConfig::default();
        assert_eq!(cfg.cache_mb, untouched.cache_mb);
        assert_eq!(cfg.sync_full, untouched.sync_full);
        assert_eq!(cfg.read_timeout_ms, untouched.read_timeout_ms);
        assert_eq!(cfg.write_timeout_ms, untouched.write_timeout_ms);

        let o = Overrides {
            host: Some("127.0.0.1".into()),
            port: Some(1),
            cert: Some("c.pem".into()),
            key: Some("k.pem".into()),
            sync_full: Some(false),
            max_rows: Some(3),
            temp_store_memory: Some(false),
            cache_mb: Some(4),
            mmap_mb: Some(5),
            read_pool_size: Some(6),
            slow_ms: Some(7),
            max_conns: Some(8),
            max_line_bytes: Some(2048),
            max_result_bytes: Some(9),
            query_timeout_ms: Some(10),
        };
        o.apply_to(&mut cfg);
        assert!(!cfg.sync_full);
        assert_eq!(cfg.max_rows, 3);
        assert!(!cfg.temp_store_memory);
        assert_eq!(cfg.cache_mb, 4);
        assert_eq!(cfg.mmap_mb, 5);
        assert_eq!(cfg.read_pool_size, 6);
        assert_eq!(cfg.slow_ms, 7);
        assert_eq!(cfg.max_conns, 8);
        assert_eq!(cfg.max_line_bytes, 2048);
        assert_eq!(cfg.max_result_bytes, 9);
        // One flag, both directions.
        assert_eq!(cfg.read_timeout_ms, 10);
        assert_eq!(cfg.write_timeout_ms, 10);
        assert!(usage().starts_with("usage: tinydb "));
    }
}
