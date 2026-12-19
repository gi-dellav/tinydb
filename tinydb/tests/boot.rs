//! Tests moved out of `tinydb::boot`.

use tinydb::boot::{Overrides, bind_note, num, usage, value};
use tinydb::config::DbConfig;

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
    assert!(usage().contains("[--version]"));
}
