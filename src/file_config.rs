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
    /// Cap on bytes buffered for one read result (0 = no limit, max 16 MiB).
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
                max_result_bytes: Some(cfg.max_result_bytes),
            },
            backup: BackupSection {
                enabled: Some(backup.enabled),
                keep: Some(backup.keep),
                timeout_ms: Some(backup.timeout_ms),
                verify: Some(backup.verify),
            },
        }
    }

    /// Render as TOML (used by `--print-config`).
    pub fn to_toml(&self) -> anyhow::Result<String> {
        Ok(toml::to_string_pretty(self)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_path(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "tinydb-filecfg-{tag}-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir.join("config.toml")
    }

    #[test]
    fn partial_file_only_overrides_present_keys() {
        let path = temp_path("partial");
        std::fs::write(&path, "[sqlite]\ncache_mb = 32\nsync = \"normal\"\n").unwrap();
        let file = FileConfig::load(&path).unwrap().unwrap();
        let mut cfg = DbConfig::default();
        file.apply_to(&mut cfg);
        assert_eq!(cfg.cache_mb, 32);
        assert!(!cfg.sync_full);
        // untouched keys keep the defaults
        assert_eq!(cfg.mmap_mb, DbConfig::default().mmap_mb);
        assert_eq!(cfg.max_conns, DbConfig::default().max_conns);
        assert_eq!(file.port(), None, "no [server] section");
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn missing_file_is_not_an_error() {
        let path = temp_path("missing");
        assert!(FileConfig::load(&path).unwrap().is_none());
    }

    #[test]
    fn unknown_key_is_rejected_with_the_path() {
        let path = temp_path("unknown");
        std::fs::write(&path, "[sqlite]\ncache_mb = 32\nchache_mb = 8\n").unwrap();
        let err = FileConfig::load(&path).unwrap_err().to_string();
        assert!(err.contains("config.toml"), "{err}");
        assert!(err.contains("chache_mb"), "{err}");
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn bad_enum_value_is_rejected() {
        let path = temp_path("bad-enum");
        std::fs::write(&path, "[sqlite]\nsync = \"maybe\"\n").unwrap();
        assert!(FileConfig::load(&path).is_err());
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn server_section_is_read() {
        let path = temp_path("server");
        std::fs::write(
            &path,
            "[server]\nport = 5000\nhost = \"0.0.0.0\"\ncert = \"/tmp/c.pem\"\nkey = \"/tmp/k.pem\"\n",
        )
        .unwrap();
        let file = FileConfig::load(&path).unwrap().unwrap();
        assert_eq!(file.port(), Some(5000));
        assert_eq!(file.host(), Some("0.0.0.0"));
        assert_eq!(file.cert(), Some("/tmp/c.pem"));
        assert_eq!(file.key(), Some("/tmp/k.pem"));
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn every_key_applies() {
        let path = temp_path("all");
        std::fs::write(
            &path,
            "[server]\nport = 1\n\
             [sqlite]\nsync = \"normal\"\ntemp_store = \"file\"\ncache_mb = 8\n\
             mmap_mb = 16\nread_pool_size = 2\n\
             [limits]\nmax_rows = 7\nslow_ms = 9\nmax_conns = 4\n\
             max_line_bytes = 2048\nread_timeout_ms = 11\nwrite_timeout_ms = 12\n\
             max_result_bytes = 4096\n\
             [backup]\nenabled = false\nkeep = 1\ntimeout_ms = 100\nverify = false\n",
        )
        .unwrap();
        let file = FileConfig::load(&path).unwrap().unwrap();
        let mut cfg = DbConfig::default();
        file.apply_to(&mut cfg);
        assert_eq!(cfg.sync_full, false);
        assert_eq!(cfg.temp_store_memory, false);
        assert_eq!(cfg.cache_mb, 8);
        assert_eq!(cfg.mmap_mb, 16);
        assert_eq!(cfg.read_pool_size, 2);
        assert_eq!(cfg.max_rows, 7);
        assert_eq!(cfg.slow_ms, 9);
        assert_eq!(cfg.max_conns, 4);
        assert_eq!(cfg.max_line_bytes, 2048);
        assert_eq!(cfg.read_timeout_ms, 11);
        assert_eq!(cfg.write_timeout_ms, 12);
        assert_eq!(cfg.max_result_bytes, 4096);
        let mut backup = BackupConfig::default();
        file.apply_to_backup(&mut backup);
        assert!(!backup.enabled);
        assert_eq!(backup.keep, 1);
        assert_eq!(backup.timeout_ms, 100);
        assert!(!backup.verify);
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn unreadable_file_is_an_error_naming_the_path() {
        // A directory can be stat'ed but not read as a file.
        let dir = temp_path("dir").parent().unwrap().to_path_buf();
        let err = FileConfig::load(&dir).unwrap_err().to_string();
        assert!(err.contains("tinydb-filecfg"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_empty_file_leaves_every_default_in_place() {
        let mut cfg = DbConfig {
            cache_mb: 1,
            mmap_mb: 1,
            read_pool_size: 1,
            max_rows: 1,
            slow_ms: 1,
            max_conns: 1,
            max_line_bytes: 2048,
            read_timeout_ms: 1,
            write_timeout_ms: 1,
            max_result_bytes: 1,
            sync_full: false,
            temp_store_memory: false,
        };
        FileConfig::default().apply_to(&mut cfg);
        let untouched = DbConfig {
            cache_mb: 1,
            mmap_mb: 1,
            read_pool_size: 1,
            max_rows: 1,
            slow_ms: 1,
            max_conns: 1,
            max_line_bytes: 2048,
            read_timeout_ms: 1,
            write_timeout_ms: 1,
            max_result_bytes: 1,
            sync_full: false,
            temp_store_memory: false,
        };
        assert_eq!(cfg.cache_mb, untouched.cache_mb);
        assert_eq!(cfg.sync_full, untouched.sync_full);
        assert_eq!(cfg.temp_store_memory, untouched.temp_store_memory);
        assert_eq!(cfg.read_pool_size, untouched.read_pool_size);
        let mut backup = BackupConfig::default();
        FileConfig::default().apply_to_backup(&mut backup);
        assert!(backup.enabled);
        assert_eq!(backup.keep, BackupConfig::default().keep);
        assert_eq!(backup.timeout_ms, BackupConfig::default().timeout_ms);
        assert_eq!(backup.verify, BackupConfig::default().verify);
    }

    #[test]
    fn from_effective_emits_the_full_and_memory_spellings() {
        let cfg = DbConfig {
            sync_full: true,
            temp_store_memory: true,
            ..DbConfig::default()
        };
        let file = FileConfig::from_effective(
            4777,
            "127.0.0.1",
            Path::new("/tmp/c.pem"),
            Path::new("/tmp/k.pem"),
            &cfg,
            &BackupConfig::default(),
        );
        assert_eq!(file.sqlite.sync, Some(SyncMode::Full));
        assert_eq!(file.sqlite.temp_store, Some(TempStore::Memory));
        assert!(file.to_toml().unwrap().contains("temp_store = \"memory\""));
    }

    #[test]
    fn effective_config_round_trips() {
        let cfg = DbConfig {
            cache_mb: 128,
            sync_full: false,
            temp_store_memory: false,
            max_rows: 500,
            ..DbConfig::default()
        };
        let backup = BackupConfig {
            keep: 3,
            verify: false,
            ..BackupConfig::default()
        };
        let file = FileConfig::from_effective(
            4778,
            "127.0.0.1",
            Path::new("/tmp/c.pem"),
            Path::new("/tmp/k.pem"),
            &cfg,
            &backup,
        );
        let text = file.to_toml().unwrap();
        let back: FileConfig = toml::from_str(&text).unwrap();
        let mut merged = DbConfig::default();
        back.apply_to(&mut merged);
        assert_eq!(merged.cache_mb, 128);
        assert!(!merged.sync_full);
        assert!(!merged.temp_store_memory);
        assert_eq!(merged.max_rows, 500);
        assert_eq!(merged.max_result_bytes, cfg.max_result_bytes);
        assert_eq!(back.port(), Some(4778));
        assert_eq!(back.host(), Some("127.0.0.1"));
        assert_eq!(back.key(), Some("/tmp/k.pem"));
        // The [backup] section round-trips too.
        let mut merged_backup = BackupConfig::default();
        back.apply_to_backup(&mut merged_backup);
        assert_eq!(merged_backup.keep, 3);
        assert!(!merged_backup.verify);
        assert!(merged_backup.enabled, "untouched keys keep the default");
        // a dumped file is a valid input file
        assert!(merged.validate().is_ok());
    }
}
