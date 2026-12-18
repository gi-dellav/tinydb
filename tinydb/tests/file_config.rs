//! Tests moved out of `tinydb::file_config`.

use std::path::Path;

use tinydb::config::{BackupConfig, DbConfig};
use tinydb::file_config::{FileConfig, SyncMode, TempStore};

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
    assert!(!cfg.sync_full);
    assert!(!cfg.temp_store_memory);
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
        handshake_timeout_ms: 1,
        auth_timeout_ms: 1,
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
        handshake_timeout_ms: 1,
        auth_timeout_ms: 1,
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
