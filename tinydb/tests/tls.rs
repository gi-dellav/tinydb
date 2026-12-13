//! Tests moved out of `tinydb::tls`.

use std::sync::Arc;

use tinydb::paths::TinyPaths;
use tinydb::tls::{acceptor, cert_fingerprint, fingerprint, load_or_generate};

use std::path::PathBuf;

fn temp_paths(tag: &str) -> TinyPaths {
    let root = std::env::temp_dir().join(format!(
        "tinydb-tls-{}-{tag}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = std::fs::remove_dir_all(&root);
    TinyPaths::from_root(root)
}

#[test]
fn fingerprint_is_stable_and_prefixed() {
    let a = fingerprint(b"hello");
    assert_eq!(a, fingerprint(b"hello"));
    assert_ne!(a, fingerprint(b"hello!"));
    assert!(a.starts_with("sha256:"));
    // 64 hex chars of digest.
    assert_eq!(a.len(), "sha256:".len() + 64);
}

#[test]
fn generated_cert_fingerprint_matches_served_file() {
    let paths = temp_paths("gen");
    load_or_generate(&paths, true).unwrap();
    let fp = cert_fingerprint(&paths).unwrap();
    assert!(fp.starts_with("sha256:"));
    // Reloading does not regenerate: same identity.
    let config = load_or_generate(&paths, false).unwrap();
    assert!(Arc::strong_count(&config) >= 1);
    assert_eq!(cert_fingerprint(&paths).unwrap(), fp);
    let _ = std::fs::remove_dir_all(PathBuf::from(&paths.root));
}

#[test]
fn regen_rotates_identity() {
    let paths = temp_paths("regen");
    load_or_generate(&paths, false).unwrap();
    let first = cert_fingerprint(&paths).unwrap();
    load_or_generate(&paths, true).unwrap();
    let second = cert_fingerprint(&paths).unwrap();
    assert_ne!(first, second);
    let _ = std::fs::remove_dir_all(PathBuf::from(&paths.root));
}

#[test]
fn acceptor_wraps_the_server_config() {
    let paths = temp_paths("acceptor");
    let config = load_or_generate(&paths, false).unwrap();
    // The acceptor is just a handle around the same `Arc`.
    assert!(Arc::strong_count(&config) >= 1);
    let _acceptor = acceptor(config);
    let _ = std::fs::remove_dir_all(PathBuf::from(&paths.root));
}

#[test]
fn empty_or_partial_pem_files_are_reported() {
    let paths = temp_paths("empty-pem");
    std::fs::create_dir_all(&paths.certs_dir).unwrap();
    // Cert present but empty (or not a certificate at all).
    std::fs::write(&paths.cert_file, b"").unwrap();
    std::fs::write(&paths.key_file, b"").unwrap();
    let err = load_or_generate(&paths, false).unwrap_err().to_string();
    assert!(err.contains("no certificates"), "{err}");
    assert!(cert_fingerprint(&paths).is_err(), "no cert to fingerprint");

    // A real certificate with no private key next to it.
    let mut params = rcgen::CertificateParams::new(vec!["tinydb".to_string()]).unwrap();
    params.subject_alt_names.clear();
    let key = rcgen::KeyPair::generate().unwrap();
    std::fs::write(&paths.cert_file, params.self_signed(&key).unwrap().pem()).unwrap();
    let err = load_or_generate(&paths, false).unwrap_err().to_string();
    assert!(err.contains("no private key"), "{err}");
    // Fingerprinting only needs the certificate, so it still works.
    assert!(cert_fingerprint(&paths).unwrap().starts_with("sha256:"));
    let _ = std::fs::remove_dir_all(PathBuf::from(&paths.root));
}
