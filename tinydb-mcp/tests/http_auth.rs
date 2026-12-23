//! End-to-end checks for the networked transport: a request without a valid
//! token must be refused by the transport itself (401 + `WWW-Authenticate`),
//! never by the tool layer, and a valid token must get past it.
//!
//! The tinydb side is a closed port on purpose: these tests never reach it, so
//! they prove the auth boundary and nothing else.

#![cfg(feature = "http")]

use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

fn root(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("tinydb-mcp-http-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// A port nothing listens on: bind one, then let it go.
fn free_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

/// `client.toml` with one saved server, plus the token file that names it.
fn store(root: &Path) -> PathBuf {
    std::fs::write(
        root.join("client.toml"),
        "default = \"prod\"\n\n[servers.prod]\nhost = \"127.0.0.1\"\nport = 4777\n\
         user = \"alice\"\npassword = \"s3cret\"\n",
    )
    .unwrap();
    let tokens = root.join("tokens.json");
    std::fs::write(
        &tokens,
        r#"{"tokens": {"tok-a-0123456789abcdef0123456789abcdef": "prod"}}"#,
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tokens, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    tokens
}

/// Start the server on `port` and wait until it accepts connections.
fn serve(root: &Path, port: u16, extra: &[&str]) -> Child {
    let mut child = Command::new(env!("CARGO_BIN_EXE_tinydb-mcp"))
        .args([
            "--insecure",
            "--http",
            &format!("127.0.0.1:{port}"),
            "--host",
            "127.0.0.1",
            "--port",
            &free_port().to_string(),
        ])
        .args(extra)
        .env("TINYDB_ROOT", root)
        .env("HOME", root)
        .env("TINYDB_CLIENT_STORE", "file")
        .env_remove("TINYDB_SERVER")
        .env_remove("TINYDB_USER")
        .env_remove("TINYDB_PASS")
        .env_remove("TINYDB_AUTH")
        .env_remove("TINYDB_TOKEN")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn tinydb-mcp");
    let deadline = Instant::now() + Duration::from_secs(20);
    while Instant::now() < deadline {
        if TcpStream::connect(("127.0.0.1", port)).is_ok() {
            return child;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let _ = child.kill();
    let _ = child.wait();
    panic!("tinydb-mcp --http 127.0.0.1:{port} never accepted a connection");
}

/// One hand-written HTTP/1.1 POST: the workspace has no HTTP client and this
/// skips a dependency for four requests.
fn post(port: u16, authorization: Option<&str>) -> (u16, String) {
    let body = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"server_status","arguments":{}}}"#;
    let mut head = format!(
        "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\
         Content-Type: application/json\r\nAccept: application/json, text/event-stream\r\n\
         Content-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    if let Some(value) = authorization {
        head.push_str(&format!("Authorization: {value}\r\n"));
    }
    head.push_str("\r\n");

    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    stream.write_all(head.as_bytes()).unwrap();
    stream.write_all(body.as_bytes()).unwrap();
    let mut raw = String::new();
    let _ = stream.read_to_string(&mut raw);
    let status = raw
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    (status, raw)
}

#[test]
fn a_request_without_a_token_is_a_401_with_a_challenge() {
    let dir = root("no-token");
    let tokens = store(&dir);
    let port = free_port();
    let mut child = serve(
        &dir,
        port,
        &["--auth", "token", "--token-file", tokens.to_str().unwrap()],
    );

    let (status, raw) = post(port, None);
    assert_eq!(status, 401, "{raw}");
    // Header names are lowercased on the wire.
    let headers = raw.to_ascii_lowercase();
    assert!(headers.contains("www-authenticate"), "{raw}");
    assert!(headers.contains("bearer realm="), "{raw}");

    let (status, raw) = post(port, Some("Bearer not-a-token"));
    assert_eq!(status, 401, "{raw}");

    let (status, raw) = post(port, Some("Bearer tok-a-0123456789abcdef0123456789abcdef"));
    assert_ne!(status, 401, "a listed token must pass the transport: {raw}");
    // The middleware's identity has to reach the tool handler; if it did not,
    // the tool would answer "no credentials" instead of reporting tinydb.
    // `server_status` names the identity it resolved, so that line is proof
    // the request reached the tool and the tinydb call was attempted.
    assert!(
        !raw.contains("no credentials"),
        "the token became an identity: {raw}"
    );
    assert!(
        raw.contains("user: alice"),
        "the saved profile's user reached the tool: {raw}"
    );

    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn password_mode_still_takes_the_header_per_request() {
    let dir = root("password-mode");
    store(&dir);
    let port = free_port();
    // No --auth token: the transport keeps the pre-authenticated behaviour and
    // never inserts an identity, so the tool layer parses the header itself.
    let mut child = serve(&dir, port, &["--auth", "password"]);

    let (status, raw) = post(port, None);
    assert_ne!(status, 401, "password mode has no middleware: {raw}");
    let (status, raw) = post(port, Some("Bearer alice:s3cret"));
    assert_ne!(status, 401, "{raw}");

    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_dir_all(&dir);
}
