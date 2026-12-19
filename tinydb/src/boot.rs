//! Command-line parsing: the `--help` text, the flag values, and how they
//! overlay `config.toml`.

use anyhow::bail;

use crate::config::DbConfig;

/// `usage: tinydb ...` — printed for `--help` and on any bad flag.
pub fn usage() -> &'static str {
    "usage: tinydb [--config FILE] [--no-config] [--print-config] [--host IP] [--port PORT] [--cert FILE] [--key FILE] [--regen-cert] [--bootstrap-admin USER:PASS] [--reset-password USER:NEWPASS] [--sync-full|--sync-normal] [--max-rows N] [--temp-store memory|file] [--cache-mb N] [--mmap-mb N] [--read-pool-size N] [--slow-ms N] [--max-conns N] [--max-line-bytes N] [--max-result-bytes N] [--query-timeout-ms N] [--version]"
}

/// Say plainly when the listener is reachable from other machines.
pub fn bind_note(ip: std::net::IpAddr) -> &'static str {
    match ip {
        std::net::IpAddr::V4(v4) if v4.is_loopback() => "loopback only (this machine)",
        std::net::IpAddr::V6(v6) if v6.is_loopback() => "loopback only (this machine)",
        std::net::IpAddr::V4(v4) if v4.is_unspecified() => "all interfaces — firewalled?",
        std::net::IpAddr::V6(v6) if v6.is_unspecified() => "all interfaces — firewalled?",
        _ => "one interface — firewalled?",
    }
}

/// Command-line values. Each is `Option` so an absent flag leaves the
/// `config.toml` value in place.
#[derive(Default)]
pub struct Overrides {
    pub host: Option<String>,
    pub port: Option<u16>,
    pub cert: Option<String>,
    pub key: Option<String>,
    pub sync_full: Option<bool>,
    pub max_rows: Option<usize>,
    pub temp_store_memory: Option<bool>,
    pub cache_mb: Option<u64>,
    pub mmap_mb: Option<u64>,
    pub read_pool_size: Option<usize>,
    pub slow_ms: Option<u64>,
    pub max_conns: Option<usize>,
    pub max_line_bytes: Option<usize>,
    pub max_result_bytes: Option<usize>,
    pub query_timeout_ms: Option<u64>,
}

impl Overrides {
    /// Overlay the flags onto `cfg` (highest precedence).
    pub fn apply_to(&self, cfg: &mut DbConfig) {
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
pub fn value(args: &mut impl Iterator<Item = String>, flag: &str) -> anyhow::Result<String> {
    args.next()
        .ok_or_else(|| anyhow::anyhow!("{}\n{flag} needs a value", usage()))
}

/// Parse a flag's value, naming the flag on failure.
pub fn num<T: std::str::FromStr>(flag: &str, raw: &str) -> anyhow::Result<T> {
    raw.parse()
        .map_err(|_| anyhow::anyhow!("invalid {flag} '{raw}'"))
}

/// The `--temp-store` spelling: `memory|file`.
pub fn temp_store_flag(raw: &str) -> anyhow::Result<bool> {
    match raw {
        "memory" => Ok(true),
        "file" => Ok(false),
        _ => bail!("{}\n--temp-store wants memory|file", usage()),
    }
}
