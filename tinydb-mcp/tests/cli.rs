//! Binary-level tests for `main()` and the wiring in `lib.rs`: argument
//! handling, the stdio banner, and the rule that stdout is the MCP wire while
//! every diagnostic goes to stderr.
//!
//! Each run gets a throwaway `TINYDB_ROOT`/`HOME` with the file store forced, so
//! the developer's own `~/.tinydb` (and keyring) is never touched.

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::mpsc;
use std::time::Duration;

fn root(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("tinydb-mcp-it-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// A port nothing listens on: bind one, then let it go.
fn closed_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

/// Run the binary with closed stdin (so the stdio handshake hits EOF at once)
/// and an isolated, certificate-free home. Panics after 20s instead of hanging.
fn mcp(root: &Path, args: &[&str]) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_tinydb-mcp"))
        .args(args)
        .env("TINYDB_ROOT", root)
        .env("HOME", root)
        .env("TINYDB_CLIENT_STORE", "file")
        .env_remove("TINYDB_SERVER")
        .env_remove("TINYDB_USER")
        .env_remove("TINYDB_PASS")
        .env_remove("TINYDB_NEW_PASS")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn tinydb-mcp");
    child.stdin.take().unwrap().write_all(b"").unwrap();
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(child.wait_with_output());
    });
    match rx.recv_timeout(Duration::from_secs(20)) {
        Ok(out) => out.expect("tinydb-mcp output"),
        Err(_) => panic!("tinydb-mcp {args:?} did not finish in 20s"),
    }
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).to_string()
}

#[test]
fn without_credentials_it_fails_and_names_what_is_missing() {
    let dir = root("no-creds");
    let out = mcp(&dir, &["--insecure"]);
    assert!(!out.status.success(), "a stdio server needs an identity");
    assert!(stderr(&out).contains("no username"), "{}", stderr(&out));
    assert!(out.stdout.is_empty(), "stdout is the MCP wire");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn without_a_certificate_it_explains_the_fix() {
    let dir = root("no-cert");
    let out = mcp(&dir, &["--user", "alice", "--password", "pw"]);
    assert!(!out.status.success());
    let err = stderr(&out);
    assert!(err.contains("no pinned certificate"), "{err}");
    assert!(err.contains("--trust-cert"), "{err}");
    assert!(out.stdout.is_empty(), "stdout is the MCP wire");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn the_stdio_banner_goes_to_stderr() {
    let dir = root("banner");
    // stdin is already closed, so the handshake fails after the banner.
    let out = mcp(
        &dir,
        &[
            "--insecure",
            "--user",
            "alice",
            "--password",
            "pw",
            "--read-only",
        ],
    );
    let err = stderr(&out);
    assert!(err.contains("tinydb-mcp "), "{err}");
    assert!(
        err.contains("stdio transport, read_only=true, allow_admin=false"),
        "{err}"
    );
    assert!(!out.status.success(), "the handshake cannot complete");
    assert!(out.stdout.is_empty(), "stdout is the MCP wire");
    let _ = std::fs::remove_dir_all(&dir);
}

/// A store file with one saved server: it supplies host, port, credentials and
/// the pinned certificate in one `--server NAME` flag.
fn saved_profile(root: &Path) {
    let port = closed_port();
    std::fs::write(
        root.join("client.toml"),
        format!(
            "default = \"prod\"\n\n[servers.prod]\nhost = \"127.0.0.1\"\nport = {port}\n\
             user = \"alice\"\npassword = \"s3cret\"\ncert_pem = \
             \"-----BEGIN CERTIFICATE-----\\nAAAA\\n-----END CERTIFICATE-----\\n\"\n"
        ),
    )
    .unwrap();
}

#[test]
fn a_saved_profile_supplies_the_identity_and_the_certificate() {
    let dir = root("saved");
    saved_profile(&dir);
    let out = mcp(&dir, &["--server", "prod"]);
    let err = stderr(&out);
    // Reaching the banner proves the profile was accepted: no missing password
    // and no missing certificate.
    assert!(
        err.contains("stdio transport, read_only=false, allow_admin=false"),
        "{err}"
    );
    assert!(!err.contains("no password"), "{err}");
    assert!(!err.contains("no pinned certificate"), "{err}");
    assert!(!err.contains("no username"), "{err}");
    assert!(out.stdout.is_empty(), "stdout is the MCP wire");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn an_unknown_saved_profile_is_a_clear_error() {
    let dir = root("unknown-profile");
    let out = mcp(&dir, &["--server", "prod"]);
    assert!(!out.status.success());
    assert!(
        stderr(&out).contains("unknown server 'prod'"),
        "{}",
        stderr(&out)
    );
    assert!(out.stdout.is_empty(), "stdout is the MCP wire");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
#[cfg(not(feature = "http"))]
fn http_mode_without_the_feature_build_is_refused() {
    let dir = root("http-off");
    let out = mcp(&dir, &["--insecure", "--http", "127.0.0.1:0"]);
    assert!(!out.status.success());
    assert!(stderr(&out).contains("`http` feature"), "{}", stderr(&out));
    assert!(out.stdout.is_empty(), "stdout is the MCP wire");
    let _ = std::fs::remove_dir_all(&dir);
}
