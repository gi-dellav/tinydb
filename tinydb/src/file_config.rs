//! `<root>/config.toml` — startup tuning for the server.
//!
//! Read once at startup, never reloaded. Precedence, lowest to highest:
//! [`DbConfig::default`] < this file < command-line flags.
//!
//! Secrets are deliberately absent: create the first admin with
//! `--bootstrap-admin` instead of writing a password to disk.

use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::config::{BackupConfig, DbConfig};

/// `PRAGMA synchronous`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SyncMode {
    /// fsync every commit (durable, slower).
    Full,
    /// Skip the fsync (fast, tiny power-loss window).
    Normal,
}

/// `PRAGMA temp_store`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TempStore {
    /// Keep sorts/temp tables in RAM.
    Memory,
    /// Spill them to disk.
    File,
}

/// Parsed `config.toml`. Every field is optional: absent means "leave the
/// default (or the flag) alone".
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct FileConfig {
    pub server: ServerSection,
    pub sqlite: SqliteSection,
    pub limits: LimitsSection,
    pub backup: BackupSection,
}

/// Server-side snapshot policy (mapped onto [`BackupConfig`]).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct BackupSection {
    /// `false` disables the `db_backup*`/`db_restore` ops.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    /// Snapshots kept per database after taking a new one (0 = keep all).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub keep: Option<usize>,
    /// Abort a snapshot after this many ms (0 = no limit).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
    /// `PRAGMA quick_check` each snapshot before publishing it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verify: Option<bool>,
    /// Seconds between automatic snapshots of every database (0 = manual only).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub every_s: Option<u64>,
    /// Shell command run after a round of snapshots; `{dir}` = backups dir.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upload_cmd: Option<String>,
}

/// Where the server listens and which certificate it serves.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ServerSection {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    /// IP address to bind (`"127.0.0.1"` = loopback only).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    /// PEM certificate path; `--cert` still wins.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cert: Option<String>,
    /// PEM private-key path; `--key` still wins.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
}

/// SQLite tuning (mapped onto [`DbConfig`]).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SqliteSection {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sync: Option<SyncMode>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub temp_store: Option<TempStore>,
    /// Page cache per connection, MiB (1..4096).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cache_mb: Option<u64>,
    /// mmap window per connection, MiB (0..8192).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mmap_mb: Option<u64>,
    /// Read-only connections kept per DB (1..64).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub read_pool_size: Option<usize>,
}

/// Caps that protect the server from one expensive client.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LimitsSection {
    /// Max rows in one response (0 = no limit).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_rows: Option<usize>,
    /// Log queries slower than this, ms.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub slow_ms: Option<u64>,
    /// Max concurrent client connections, 1..4096.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_conns: Option<usize>,
    /// Max bytes in one request line (>= 1024).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_line_bytes: Option<usize>,
    /// Abort a read statement after this many ms (0 = no limit).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub read_timeout_ms: Option<u64>,
    /// Abort a write statement after this many ms (0 = no limit).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub write_timeout_ms: Option<u64>,
    /// Give up on a TLS handshake after this many ms (0 = no limit).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub handshake_timeout_ms: Option<u64>,
    /// Require the first login within this many ms of connecting (0 = no limit).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auth_timeout_ms: Option<u64>,
    /// Cap on bytes buffered for one read result (0 = no limit, max 64 MiB).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_result_bytes: Option<usize>,
}

impl FileConfig {
    /// Read and parse `path`. A missing file is `Ok(None)`; malformed TOML or
    /// an unknown key is an error naming the file.
    pub fn load(path: &Path) -> anyhow::Result<Option<Self>> {
        let text = match std::fs::read_to_string(path) {
            Ok(text) => text,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(anyhow::anyhow!("{}: {e}", path.display())),
        };
        toml::from_str(&text)
            .map(Some)
            .map_err(|e| anyhow::anyhow!("{}: {e}", path.display()))
    }

    /// Overlay the file's values onto `cfg`, leaving absent keys untouched.
    pub fn apply_to(&self, cfg: &mut DbConfig) {
        if let Some(v) = self.sqlite.sync {
            cfg.sync_full = v == SyncMode::Full;
        }
        if let Some(v) = self.sqlite.temp_store {
            cfg.temp_store_memory = v == TempStore::Memory;
        }
        if let Some(v) = self.sqlite.cache_mb {
            cfg.cache_mb = v;
        }
        if let Some(v) = self.sqlite.mmap_mb {
            cfg.mmap_mb = v;
        }
        if let Some(v) = self.sqlite.read_pool_size {
            cfg.read_pool_size = v;
        }
        if let Some(v) = self.limits.max_rows {
            cfg.max_rows = v;
        }
        if let Some(v) = self.limits.slow_ms {
            cfg.slow_ms = v;
        }
        if let Some(v) = self.limits.max_conns {
            cfg.max_conns = v;
        }
        if let Some(v) = self.limits.max_line_bytes {
            cfg.max_line_bytes = v;
        }
        if let Some(v) = self.limits.read_timeout_ms {
            cfg.read_timeout_ms = v;
        }
        if let Some(v) = self.limits.write_timeout_ms {
            cfg.write_timeout_ms = v;
        }
        if let Some(v) = self.limits.handshake_timeout_ms {
            cfg.handshake_timeout_ms = v;
        }
        if let Some(v) = self.limits.auth_timeout_ms {
            cfg.auth_timeout_ms = v;
        }
        if let Some(v) = self.limits.max_result_bytes {
            cfg.max_result_bytes = v;
        }
    }

    /// Overlay the `[backup]` section onto `cfg`.
    pub fn apply_to_backup(&self, cfg: &mut BackupConfig) {
        if let Some(v) = self.backup.enabled {
            cfg.enabled = v;
        }
        if let Some(v) = self.backup.keep {
            cfg.keep = v;
        }
        if let Some(v) = self.backup.timeout_ms {
            cfg.timeout_ms = v;
        }
        if let Some(v) = self.backup.verify {
            cfg.verify = v;
        }
        if let Some(v) = self.backup.every_s {
            cfg.every_s = v;
        }
        if let Some(v) = &self.backup.upload_cmd {
            cfg.upload_cmd = Some(v.clone());
        }
    }

    pub fn port(&self) -> Option<u16> {
        self.server.port
    }

    pub fn host(&self) -> Option<&str> {
        self.server.host.as_deref()
    }

    pub fn cert(&self) -> Option<&str> {
        self.server.cert.as_deref()
    }

    pub fn key(&self) -> Option<&str> {
        self.server.key.as_deref()
    }

    /// Snapshot of the merged settings, used by `--print-config` to emit a
    /// fully-populated starter file.
    pub fn from_effective(
        port: u16,
        host: &str,
        cert: &Path,
        key: &Path,
        cfg: &DbConfig,
        backup: &BackupConfig,
    ) -> Self {
        Self {
            server: ServerSection {
                port: Some(port),
                host: Some(host.to_string()),
                cert: Some(cert.display().to_string()),
                key: Some(key.display().to_string()),
            },
            sqlite: SqliteSection {
                sync: Some(if cfg.sync_full {
                    SyncMode::Full
                } else {
                    SyncMode::Normal
                }),
                temp_store: Some(if cfg.temp_store_memory {
                    TempStore::Memory
                } else {
                    TempStore::File
                }),
                cache_mb: Some(cfg.cache_mb),
                mmap_mb: Some(cfg.mmap_mb),
                read_pool_size: Some(cfg.read_pool_size),
            },
            limits: LimitsSection {
                max_rows: Some(cfg.max_rows),
                slow_ms: Some(cfg.slow_ms),
                max_conns: Some(cfg.max_conns),
                max_line_bytes: Some(cfg.max_line_bytes),
                read_timeout_ms: Some(cfg.read_timeout_ms),
                write_timeout_ms: Some(cfg.write_timeout_ms),
                handshake_timeout_ms: Some(cfg.handshake_timeout_ms),
                auth_timeout_ms: Some(cfg.auth_timeout_ms),
                max_result_bytes: Some(cfg.max_result_bytes),
            },
            backup: BackupSection {
                enabled: Some(backup.enabled),
                keep: Some(backup.keep),
                timeout_ms: Some(backup.timeout_ms),
                verify: Some(backup.verify),
                every_s: Some(backup.every_s),
                upload_cmd: backup.upload_cmd.clone(),
            },
        }
    }

    /// Render as TOML (used by `--print-config`).
    pub fn to_toml(&self) -> anyhow::Result<String> {
        Ok(toml::to_string_pretty(self)?)
    }
}
