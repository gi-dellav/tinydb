//! Binary-level tests: the paths a unit test cannot reach — `main()`, saved
//! server management, and target resolution before any connection is made.
//!
//! Every run gets a throwaway `TINYDB_ROOT` with the file store forced, so the
//! developer's own `~/.tinydb` (and keyring) is never touched.

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::mpsc;
use std::time::Duration;

fn root(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("tinydb-cli-it-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// A port nothing listens on: bind one, then let it go.
fn closed_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

/// Run the binary with an isolated store and a closed stdin, so no prompt can
/// block the test. Panics after 20s instead of hanging.
fn cli(root: &Path, args: &[&str]) -> Output {
    cli_with_stdin(root, args, "")
}

fn cli_with_stdin(root: &Path, args: &[&str], stdin: &str) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_tinydb-cli"))
        .args(args)
        .env("TINYDB_ROOT", root)
        .env("TINYDB_CLIENT_STORE", "file")
        .env_remove("TINYDB_SERVER")
        .env_remove("TINYDB_USER")
        .env_remove("TINYDB_PASS")
        .env_remove("TINYDB_NEW_PASS")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn tinydb-cli");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(stdin.as_bytes())
        .expect("write stdin");
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(child.wait_with_output());
    });
    match rx.recv_timeout(Duration::from_secs(20)) {
        Ok(out) => out.expect("tinydb-cli output"),
        Err(_) => panic!("tinydb-cli {args:?} did not finish in 20s"),
    }
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).to_string()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).to_string()
}

#[test]
fn an_empty_store_says_how_to_add_a_server() {
    let dir = root("empty-list");
    let out = cli(&dir, &["server", "list"]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(
        stdout(&out).contains("no servers saved"),
        "{}",
        stdout(&out)
    );
    assert!(stdout(&out).contains("server add"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn unknown_names_are_reported_for_show_remove_and_default() {
    let dir = root("unknown");
    for args in [
        vec!["server", "show", "prod"],
        vec!["server", "remove", "prod"],
        vec!["server", "default", "prod"],
    ] {
        let out = cli(&dir, &args);
        assert!(!out.status.success(), "{args:?} should fail");
        assert!(
            stderr(&out).contains("no saved server 'prod'"),
            "{args:?}: {}",
            stderr(&out)
        );
        assert!(stdout(&out).is_empty(), "{args:?} printed to stdout");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn an_unknown_saved_server_is_a_clear_error() {
    let dir = root("unknown-profile");
    let out = cli(&dir, &["--server", "prod", "stats"]);
    assert!(!out.status.success());
    assert!(
        stderr(&out).contains("unknown server 'prod'"),
        "{}",
        stderr(&out)
    );
    assert!(stdout(&out).is_empty());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_failed_server_add_saves_nothing() {
    let dir = root("add-fails");
    let host = format!("127.0.0.1:{}", closed_port());
    let out = cli(
        &dir,
        &[
            "server",
            "add",
            "prod",
            "--host",
            &host,
            "--user",
            "alice",
            "--password",
            "pw",
            "--insecure",
        ],
    );
    assert!(
        !out.status.success(),
        "adding an unreachable server must fail"
    );
    assert!(stdout(&out).is_empty(), "{}", stdout(&out));

    // Nothing may be left behind: a broken profile would break every later run.
    let out = cli(&dir, &["server", "list"]);
    assert!(
        stdout(&out).contains("no servers saved"),
        "{}",
        stdout(&out)
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn without_a_certificate_the_error_says_what_to_do() {
    let dir = root("no-cert");
    let host = format!("127.0.0.1:{}", closed_port());
    let out = cli(
        &dir,
        &[
            "read",
            "--db",
            "shop",
            "--sql",
            "SELECT 1",
            "--host",
            &host,
            "--user",
            "u",
            "--password",
            "p",
        ],
    );
    assert!(!out.status.success());
    let err = stderr(&out);
    assert!(err.contains("no pinned certificate"), "{err}");
    assert!(err.contains("--fetch-cert"), "the fix must be named: {err}");
    assert!(stdout(&out).is_empty());
    let _ = std::fs::remove_dir_all(&dir);
}

/// A store file with one saved server pointing at a closed port. The pinned
/// "certificate" is only parsed as PEM, never validated as X.509.
fn saved_profile(root: &Path) -> String {
    let port = closed_port();
    let toml = format!(
        "default = \"prod\"\n\n[servers.prod]\nhost = \"127.0.0.1\"\nport = {port}\n\
         user = \"alice\"\npassword = \"s3cret\"\ncert_pem = \
         \"-----BEGIN CERTIFICATE-----\\nAAAA\\n-----END CERTIFICATE-----\\n\"\n"
    );
    std::fs::write(root.join("client.toml"), &toml).unwrap();
    toml
}

#[test]
fn saved_servers_are_listed_shown_defaulted_and_removed() {
    let dir = root("saved");
    saved_profile(&dir);

    let out = cli(&dir, &["server", "list"]);
    assert!(out.status.success(), "{}", stderr(&out));
    let list = stdout(&out);
    assert!(list.contains("prod"), "{list}");
    assert!(list.contains("127.0.0.1"), "{list}");
    assert!(list.contains('*'), "the default is marked: {list}");
    assert!(list.contains("saved"), "{list}");
    assert!(list.contains("sha256:"), "{list}");
    assert!(
        !list.contains("s3cret"),
        "the password is never printed: {list}"
    );

    let out = cli(&dir, &["server", "show", "prod"]);
    assert!(out.status.success(), "{}", stderr(&out));
    let show = stdout(&out);
    assert!(show.contains("user:     alice"), "{show}");
    assert!(show.contains("password: (saved)"), "{show}");
    assert!(show.contains("default:  yes"), "{show}");
    assert!(
        !show.contains("s3cret"),
        "the password is never printed: {show}"
    );

    let out = cli(&dir, &["server", "default", "prod"]);
    assert!(stdout(&out).contains("default server is now 'prod'"));
    let after = std::fs::read_to_string(dir.join("client.toml")).unwrap();
    assert!(after.contains("default = \"prod\""), "{after}");
    for kept in [
        "[servers.prod]",
        "s3cret",
        "alice",
        "127.0.0.1",
        "BEGIN CERTIFICATE",
    ] {
        assert!(after.contains(kept), "{kept} was dropped: {after}");
    }

    let out = cli(&dir, &["server", "remove", "prod"]);
    assert!(stdout(&out).contains("removed 'prod'"));
    let out = cli(&dir, &["server", "list"]);
    assert!(
        stdout(&out).contains("no servers saved"),
        "{}",
        stdout(&out)
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_saved_profile_is_used_without_prompting() {
    let dir = root("saved-connect");
    let before = saved_profile(&dir);

    let out = cli(&dir, &["read", "--db", "shop", "--sql", "SELECT 1"]);
    assert!(!out.status.success(), "nothing listens on that port");
    let err = stderr(&out);
    // Host, port, certificate and credentials all came from the profile: the
    // run gets as far as connecting, and never asks for anything.
    assert!(!err.contains("no pinned certificate"), "{err}");
    assert!(!err.contains("Username for"), "no prompt: {err}");
    assert!(!err.contains("Password for"), "no prompt: {err}");
    assert!(!err.contains("unknown server"), "{err}");
    assert!(err.contains("connect"), "{err}");
    assert_eq!(
        std::fs::read_to_string(dir.join("client.toml")).unwrap(),
        before,
        "a re-used profile is not rewritten"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn credentials_are_prompted_when_stdin_is_a_pipe() {
    // No --user/--password and no saved profile: both come from stdin. This
    // also covers the non-TTY (script) path of the prompts.
    let dir = root("prompt");
    let host = format!("127.0.0.1:{}", closed_port());
    let out = cli_with_stdin(
        &dir,
        &[
            "read",
            "--db",
            "shop",
            "--sql",
            "SELECT 1",
            "--host",
            &host,
            "--insecure",
        ],
        "alice\ns3cret\n",
    );
    assert!(!out.status.success());
    let err = stderr(&out);
    assert!(err.contains("Username for 127.0.0.1"), "{err}");
    assert!(err.contains("Password for alice@"), "{err}");
    assert!(
        !err.contains("s3cret"),
        "the password is never echoed: {err}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn an_unreachable_server_reports_a_connection_error_on_stderr_only() {
    let dir = root("insecure");
    let host = format!("127.0.0.1:{}", closed_port());
    let out = cli(
        &dir,
        &[
            "read",
            "--db",
            "shop",
            "--sql",
            "SELECT 1",
            "--host",
            &host,
            "--user",
            "u",
            "--password",
            "p",
            "--insecure",
        ],
    );
    assert!(!out.status.success());
    let err = stderr(&out);
    assert!(err.contains("--insecure"), "{err}");
    assert!(err.contains("connect") || err.contains("refused"), "{err}");
    // stdout stays the data channel: errors never end up there.
    assert!(stdout(&out).is_empty(), "{}", stdout(&out));
    // --insecure must not pin or save anything.
    let out = cli(&dir, &["server", "list"]);
    assert!(
        stdout(&out).contains("no servers saved"),
        "{}",
        stdout(&out)
    );
    let _ = std::fs::remove_dir_all(&dir);
}
