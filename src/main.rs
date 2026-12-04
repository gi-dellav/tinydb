mod config;
mod db;
mod dbadmin;
mod paths;
mod server;
mod stats;
mod tls;
mod users;

use std::sync::Arc;

use crate::config::DbConfig;
use crate::db::{ReadPool, WriteRegistry};
use crate::dbadmin::DbAdmin;
use crate::paths::TinyPaths;
use crate::server::{ServerState, serve};
use crate::stats::Stats;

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

fn usage() -> &'static str {
    "usage: tinydb [--port PORT] [--cert FILE] [--key FILE] [--regen-cert] [--bootstrap-admin USER:PASS] [--sync-full|--sync-normal] [--max-rows N] [--temp-store memory|file] [--cache-mb N] [--mmap-mb N] [--read-pool-size N] [--slow-ms N] [--max-conns N] [--max-line-bytes N] [--query-timeout-ms N]"
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    print!("{LOGO}");

    let mut port: u16 = 4777;
    let mut cert_override: Option<String> = None;
    let mut key_override: Option<String> = None;
    let mut bootstrap: Option<String> = None;
    let mut regen_cert = false;
    let mut sync_full = true;
    let mut max_rows: usize = 0;
    let mut temp_store_memory = true;
    let mut cache_mb: u64 = 64;
    let mut mmap_mb: u64 = 256;
    let mut read_pool_size: usize = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(8)
        .min(8);
    let mut slow_ms: u64 = 100;
    let mut max_conns: usize = 64;
    let mut max_line_bytes: usize = 1024 * 1024;
    // `--query-timeout-ms` overrides both; otherwise reads get 30s, writes 7.5s.
    let mut query_timeout_ms: Option<u64> = None;

    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--port" => {
                let v = args
                    .next()
                    .ok_or_else(|| anyhow::anyhow!("{}\n--port needs a value", usage()))?;
                port = v.parse().map_err(|_| anyhow::anyhow!("invalid --port '{v}'"))?;
            }
            "--cert" => {
                cert_override = Some(
                    args.next()
                        .ok_or_else(|| anyhow::anyhow!("{}\n--cert needs a value", usage()))?,
                );
            }
            "--key" => {
                key_override = Some(
                    args.next()
                        .ok_or_else(|| anyhow::anyhow!("{}\n--key needs a value", usage()))?,
                );
            }
            "--regen-cert" => {
                regen_cert = true;
            }
            "--bootstrap-admin" => {
                bootstrap = Some(
                    args.next().ok_or_else(|| {
                        anyhow::anyhow!("{}\n--bootstrap-admin needs USER:PASS", usage())
                    })?,
                );
            }
            "--sync-full" => {
                sync_full = true;
            }
            // WAL + NORMAL: the fsync-free commit most deployments want.
            "--sync-normal" => {
                sync_full = false;
            }
            "--max-rows" => {
                let v = args.next().ok_or_else(|| {
                    anyhow::anyhow!("{}\n--max-rows needs a value", usage())
                })?;
                max_rows = v
                    .parse()
                    .map_err(|_| anyhow::anyhow!("invalid --max-rows '{v}'"))?;
            }
            "--temp-store" => {
                let v = args.next().ok_or_else(|| {
                    anyhow::anyhow!("{}\n--temp-store needs memory|file", usage())
                })?;
                temp_store_memory = match v.as_str() {
                    "memory" => true,
                    "file" => false,
                    _ => anyhow::bail!("{}\n--temp-store wants memory|file", usage()),
                };
            }
            "--cache-mb" => {
                let v = args.next().ok_or_else(|| {
                    anyhow::anyhow!("{}\n--cache-mb needs a value", usage())
                })?;
                cache_mb = v
                    .parse()
                    .map_err(|_| anyhow::anyhow!("invalid --cache-mb '{v}'"))?;
                if cache_mb == 0 || cache_mb > 4096 {
                    anyhow::bail!("--cache-mb must be 1..4096");
                }
            }
            "--mmap-mb" => {
                let v = args.next().ok_or_else(|| {
                    anyhow::anyhow!("{}\n--mmap-mb needs a value", usage())
                })?;
                mmap_mb = v
                    .parse()
                    .map_err(|_| anyhow::anyhow!("invalid --mmap-mb '{v}'"))?;
                if mmap_mb > 8192 {
                    anyhow::bail!("--mmap-mb must be 0..8192");
                }
            }
            "--read-pool-size" => {
                let v = args.next().ok_or_else(|| {
                    anyhow::anyhow!("{}\n--read-pool-size needs a value", usage())
                })?;
                read_pool_size = v
                    .parse()
                    .map_err(|_| anyhow::anyhow!("invalid --read-pool-size '{v}'"))?;
                if read_pool_size == 0 || read_pool_size > 64 {
                    anyhow::bail!("--read-pool-size must be 1..64");
                }
            }
            "--slow-ms" => {
                let v = args.next().ok_or_else(|| {
                    anyhow::anyhow!("{}\n--slow-ms needs a value", usage())
                })?;
                slow_ms = v
                    .parse()
                    .map_err(|_| anyhow::anyhow!("invalid --slow-ms '{v}'"))?;
            }
            "--max-conns" => {
                let v = args.next().ok_or_else(|| {
                    anyhow::anyhow!("{}\n--max-conns needs a value", usage())
                })?;
                max_conns = v
                    .parse()
                    .map_err(|_| anyhow::anyhow!("invalid --max-conns '{v}'"))?;
                if max_conns == 0 || max_conns > 4096 {
                    anyhow::bail!("--max-conns must be 1..4096");
                }
            }
            "--max-line-bytes" => {
                let v = args.next().ok_or_else(|| {
                    anyhow::anyhow!("{}\n--max-line-bytes needs a value", usage())
                })?;
                max_line_bytes = v
                    .parse()
                    .map_err(|_| anyhow::anyhow!("invalid --max-line-bytes '{v}'"))?;
                if max_line_bytes < 1024 {
                    anyhow::bail!("--max-line-bytes must be >= 1024");
                }
            }
            "--query-timeout-ms" => {
                let v = args.next().ok_or_else(|| {
                    anyhow::anyhow!("{}\n--query-timeout-ms needs a value", usage())
                })?;
                query_timeout_ms = Some(
                    v.parse()
                        .map_err(|_| anyhow::anyhow!("invalid --query-timeout-ms '{v}'"))?,
                );
            }
            "-h" | "--help" => {
                println!("{}", usage());
                return Ok(());
            }
            other => anyhow::bail!("{}\nunknown arg '{other}'", usage()),
        }
    }

    let config = Arc::new(DbConfig {
        sync_full,
        max_rows,
        temp_store_memory,
        cache_mb,
        mmap_mb,
        read_pool_size,
        slow_ms,
        max_conns,
        max_line_bytes,
        read_timeout_ms: query_timeout_ms.unwrap_or(30_000),
        write_timeout_ms: query_timeout_ms.unwrap_or(7_500),
        ..DbConfig::default()
    });

    let mut paths = TinyPaths::resolve()?;
    if let Some(c) = cert_override {
        paths.cert_file = c.into();
    }
    if let Some(k) = key_override {
        paths.key_file = k.into();
    }
    paths.ensure_dirs()?;

    // Init users.db (schema + pragmas).
    users::open_users_db(&paths.users_db, &config)?;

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
    let state = ServerState {
        writes: writes.clone(),
        reads: reads.clone(),
        admin: Arc::new(DbAdmin::new(
            paths.clone(),
            config.clone(),
            writes.clone(),
            reads,
        )),
        paths: paths.clone(),
        stats,
        config: config.clone(),
    };

    let listener = tokio::net::TcpListener::bind(("0.0.0.0", port)).await?;

    println!();
    println!("  ready — listening on 0.0.0.0:{port}");
    println!();
    kv("root", &paths.root.display().to_string());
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

/// Resolve on SIGINT or SIGTERM (the latter is what systemd sends).
async fn wait_for_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        match signal(SignalKind::terminate()) {
            Ok(mut term) => {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = term.recv() => {}
                }
            }
            Err(_) => {
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
