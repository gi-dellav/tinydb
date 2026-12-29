//! End-to-end runs of the real binary: argument parsing, startup, shutdown.
//!
//! These tests spawn `target/.../tinydb` itself (not `main()` in-process), so
//! they cover exactly what a deployment runs: flags, `config.toml`, TLS
//! generation, the SIGINT/SIGTERM path and the bootstrap block.

use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdout, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_tinydb")
}

fn temp_root(tag: &str) -> PathBuf {
    let root = std::env::temp_dir().join(format!(
        "tinydb-cli-{tag}-{}-{}",
        std::process::id(),
        rand::random::<u64>()
    ));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    root
}

fn command(root: &Path) -> Command {
    let mut cmd = Command::new(bin());
    cmd.env("TINYDB_ROOT", root);
    cmd
}

/// Run to completion and return (status, stdout, stderr).
fn run(root: &Path, args: &[&str]) -> (ExitStatus, String, String) {
    let out = command(root)
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    (
        out.status,
        String::from_utf8_lossy(&out.stdout).to_string(),
        String::from_utf8_lossy(&out.stderr).to_string(),
    )
}

struct Running {
    child: Child,
    out: Option<BufReader<ChildStdout>>,
    log: String,
}

/// Windows has no POSIX signals: the stop signals are delivered as console
/// events instead, which requires the server to own a process group of its
/// own (so the event does not hit the test harness too).
#[cfg(windows)]
fn in_own_process_group(cmd: &mut Command) {
    use std::os::windows::process::CommandExt;
    const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
    cmd.creation_flags(CREATE_NEW_PROCESS_GROUP);
}

#[cfg(not(windows))]
fn in_own_process_group(_cmd: &mut Command) {}

/// Send `sig` (e.g. `-TERM`) to the server; `false` if the OS refused.
///
/// On unix this is `kill`. On Windows the equivalent of SIGINT/SIGTERM is a
/// console control event: `GenerateConsoleCtrlEvent` is aimed at the server's
/// process group, and only `CTRL_BREAK_EVENT` can be aimed at a group at all
/// (`CTRL_C_EVENT` is silently dropped for a group other than the caller's).
#[cfg(unix)]
fn send_stop(child: &Child, sig: &str) -> bool {
    Command::new("kill")
        .args([sig, &child.id().to_string()])
        .status()
        .unwrap()
        .success()
}

#[cfg(windows)]
fn send_stop(child: &Child, _sig: &str) -> bool {
    const CTRL_BREAK_EVENT: u32 = 1;
    unsafe extern "system" {
        fn GenerateConsoleCtrlEvent(event: u32, group: u32) -> i32;
    }
    // SAFETY: no pointers cross the boundary; both arguments are plain u32s.
    unsafe { GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, child.id()) != 0 }
}

impl Running {
    fn start(cmd: &mut Command, args: &[&str]) -> Self {
        in_own_process_group(cmd);
        let mut child = cmd
            .args(args)
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let out = BufReader::new(child.stdout.take().unwrap());
        Self {
            child,
            out: Some(out),
            log: String::new(),
        }
    }

    fn start_root(root: &Path, args: &[&str]) -> Self {
        let mut cmd = command(root);
        Self::start(&mut cmd, args)
    }

    /// Read stdout until a line contains `needle` (panics on early exit).
    fn read_until(&mut self, needle: &str) -> String {
        let mut line = String::new();
        loop {
            line.clear();
            let n = self.out.as_mut().unwrap().read_line(&mut line).unwrap();
            assert!(
                n > 0,
                "server exited before printing {needle:?}:\n{}",
                self.log
            );
            self.log.push_str(&line);
            if line.contains(needle) {
                return line;
            }
        }
    }

    /// Everything the server printed so far.
    fn log(&self) -> &str {
        &self.log
    }

    /// Send `sig` (e.g. `-TERM`) and wait for the process to exit cleanly.
    fn finish(mut self, sig: &str) -> String {
        let pid = self.child.id();
        assert!(
            send_stop(&self.child, sig),
            "delivering {sig} to {pid} failed"
        );
        let mut reader = self.out.take().unwrap();
        let drain = std::thread::spawn(move || {
            let mut rest = String::new();
            let _ = reader.read_to_string(&mut rest);
            rest
        });
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                assert!(status.success(), "exited with {status:?}:\n{}", self.log);
                break;
            }
            if Instant::now() > deadline {
                let _ = self.child.kill();
                panic!("server did not stop after {sig}:\n{}", self.log);
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        let rest = drain.join().unwrap();
        self.log.push_str(&rest);
        self.log
    }
}

#[test]
fn help_and_bad_flags_are_answered_without_starting() {
    let root = temp_root("usage");
    let (status, stdout, _) = run(&root, &["--help"]);
    assert!(status.success());
    assert!(stdout.contains("usage: tinydb"));
    // `-h` is the same arm.
    assert!(run(&root, &["-h"]).0.success());

    // The version printed is the one the workspace (and the release tag) has.
    let (status, stdout, _) = run(&root, &["--version"]);
    assert!(status.success());
    let line = format!("tinydb {}", env!("CARGO_PKG_VERSION"));
    assert!(stdout.trim_end().ends_with(&line), "{stdout}");
    assert!(run(&root, &["-V"]).0.success());

    let (status, _, stderr) = run(&root, &["--bogus"]);
    assert!(!status.success());
    assert!(stderr.contains("unknown arg '--bogus'"), "{stderr}");

    let (status, _, stderr) = run(&root, &["--port"]);
    assert!(!status.success());
    assert!(stderr.contains("--port needs a value"), "{stderr}");

    let (status, _, stderr) = run(&root, &["--port", "abc"]);
    assert!(!status.success());
    assert!(stderr.contains("invalid --port 'abc'"), "{stderr}");

    let (status, _, stderr) = run(&root, &["--temp-store", "tape"]);
    assert!(!status.success());
    assert!(
        stderr.contains("--temp-store wants memory|file"),
        "{stderr}"
    );

    let (status, _, stderr) = run(&root, &["--host", "localhost.example", "--print-config"]);
    assert!(!status.success());
    assert!(stderr.contains("expected an IP address"), "{stderr}");

    // A bootstrap spec without a password separator is refused at startup.
    let (status, _, stderr) = run(&root, &["--port", "0", "--bootstrap-admin", "root"]);
    assert!(!status.success());
    assert!(stderr.contains("wants USER:PASS"), "{stderr}");

    // An explicit config path that does not exist is an error, not a default.
    let missing = root.join("nope.toml");
    let (status, _, stderr) = run(&root, &["--config", missing.to_str().unwrap()]);
    assert!(!status.success());
    assert!(stderr.contains("config file not found"), "{stderr}");

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn config_file_and_command_line_values_are_validated() {
    let root = temp_root("validate");
    // From the file: the error names the file.
    std::fs::write(root.join("config.toml"), "[sqlite]\ncache_mb = 0\n").unwrap();
    let (status, _, stderr) = run(&root, &[]);
    assert!(!status.success());
    assert!(
        stderr.contains("cache_mb") && stderr.contains("config.toml"),
        "{stderr}"
    );

    // From the flags: the error names the command line, and `--no-config`
    // makes the file irrelevant.
    let (status, _, stderr) = run(&root, &["--no-config", "--cache-mb", "0"]);
    assert!(!status.success());
    assert!(stderr.contains("command line"), "{stderr}");

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn print_config_dumps_every_flag() {
    let root = temp_root("print");
    let (status, stdout, stderr) = run(
        &root,
        &[
            "--no-config",
            "--print-config",
            "--host",
            "0.0.0.0",
            "--port",
            "4778",
            "--cert",
            "/tmp/c.pem",
            "--key",
            "/tmp/k.pem",
            "--regen-cert",
            "--sync-normal",
            "--max-rows",
            "500",
            "--temp-store",
            "file",
            "--cache-mb",
            "32",
            "--mmap-mb",
            "64",
            "--read-pool-size",
            "4",
            "--slow-ms",
            "250",
            "--max-conns",
            "16",
            "--max-line-bytes",
            "2048",
            "--max-result-bytes",
            "4096",
            "--query-timeout-ms",
            "1500",
        ],
    );
    assert!(status.success(), "{stderr}");
    assert!(stdout.contains("[server]"), "{stdout}");
    assert!(stdout.contains("host = \"0.0.0.0\""), "{stdout}");
    assert!(stdout.contains("port = 4778"), "{stdout}");
    assert!(stdout.contains("sync = \"normal\""), "{stdout}");
    assert!(stdout.contains("temp_store = \"file\""), "{stdout}");
    assert!(stdout.contains("cache_mb = 32"), "{stdout}");
    assert!(stdout.contains("max_rows = 500"), "{stdout}");
    assert!(stdout.contains("write_timeout_ms = 1500"), "{stdout}");
    assert!(stdout.contains("[backup]"), "{stdout}");

    // The same flags with `--sync-full --temp-store memory` flip back.
    let (status, stdout, _) = run(
        &root,
        &[
            "--no-config",
            "--print-config",
            "--sync-full",
            "--temp-store",
            "memory",
        ],
    );
    assert!(status.success());
    assert!(stdout.contains("sync = \"full\""), "{stdout}");
    assert!(stdout.contains("temp_store = \"memory\""), "{stdout}");

    // A config file is layered underneath and shown in the dump.
    std::fs::write(
        root.join("config.toml"),
        "[server]\nport = 5000\nhost = \"127.0.0.1\"\ncert = \"/tmp/c.pem\"\nkey = \"/tmp/k.pem\"\n\
         [sqlite]\ncache_mb = 16\n[backup]\nkeep = 3\n",
    )
    .unwrap();
    let (status, stdout, stderr) = run(&root, &["--print-config"]);
    assert!(status.success(), "{stderr}");
    assert!(stdout.contains("port = 5000"), "{stdout}");
    assert!(stdout.contains("cache_mb = 16"), "{stdout}");
    assert!(stdout.contains("keep = 3"), "{stdout}");

    // `--config FILE` reads from elsewhere.
    let elsewhere = root.join("other.toml");
    std::fs::write(&elsewhere, "[server]\nport = 5001\n").unwrap();
    let (status, stdout, _) = run(
        &root,
        &["--config", elsewhere.to_str().unwrap(), "--print-config"],
    );
    assert!(status.success());
    assert!(stdout.contains("port = 5001"), "{stdout}");

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn a_missing_root_env_falls_back_to_the_home_directory() {
    let home = temp_root("home");
    let out = Command::new(bin())
        .env_remove("TINYDB_ROOT")
        .env("HOME", &home)
        .args(["--no-config", "--print-config"])
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    assert!(String::from_utf8_lossy(&out.stdout).contains("[server]"));
    let _ = std::fs::remove_dir_all(&home);
}

#[test]
fn first_boot_creates_the_admin_and_stops_on_sigterm() {
    let root = temp_root("sigterm");
    let mut srv = Running::start_root(
        &root,
        &[
            "--no-config",
            "--port",
            "0",
            "--bootstrap-admin",
            "root:a-long-secret",
            "--sync-normal",
            "--temp-store",
            "file",
            "--max-rows",
            "10",
            "--cache-mb",
            "8",
            "--mmap-mb",
            "0",
            "--read-pool-size",
            "2",
            "--slow-ms",
            "50",
            "--max-conns",
            "8",
            "--max-line-bytes",
            "4096",
            "--max-result-bytes",
            "8192",
            "--query-timeout-ms",
            "2000",
            "--cert",
            root.join("certs/cert.pem").to_str().unwrap(),
            "--key",
            root.join("certs/key.pem").to_str().unwrap(),
        ],
    );
    srv.read_until("ready — listening on");
    srv.read_until("tls sha256");
    srv.read_until("clients pin this fingerprint");
    srv.read_until("admin user");
    assert!(srv.log().contains("'root' created"), "{}", srv.log());
    let rest = srv.finish("-TERM");
    // A password given on the command line is never echoed back.
    assert!(!rest.contains("password"), "{rest}");
    assert!(rest.contains("stopped."), "{rest}");
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn a_generated_password_is_shown_once_and_sigint_stops() {
    let root = temp_root("sigint");
    let mut srv = Running::start_root(&root, &["--port", "0"]);
    srv.read_until("ready — listening on");
    srv.read_until("admin user");
    srv.read_until("shown once");
    assert!(srv.log().contains("'admin' created"), "{}", srv.log());
    let log = srv.finish("-INT");
    assert!(log.contains("stopped."), "{log}");
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn later_boots_reuse_the_users_db_and_report_the_config_file() {
    let root = temp_root("reboot");
    // First boot creates the admin.
    let mut first = Running::start_root(
        &root,
        &["--port", "0", "--bootstrap-admin", "root:password"],
    );
    first.read_until("ready — listening on");
    first.finish("-TERM");

    // Second boot: a populated users table means no bootstrap block at all,
    // and the certificate is regenerated on request.
    std::fs::write(
        root.join("config.toml"),
        "[server]\nport = 0\n[backup]\nenabled = false\n",
    )
    .unwrap();
    let mut second = Running::start_root(&root, &["--regen-cert", "--no-config", "--port", "0"]);
    second.read_until("ready — listening on");
    second.read_until("tls sha256");
    assert!(
        second.log().contains("(defaults)"),
        "no config file was read:\n{}",
        second.log()
    );
    let log = second.finish("-TERM");
    assert!(!log.contains("admin user"), "no admin was created:\n{log}");

    // With the file enabled, backups report as off and the config path shows.
    let mut third = Running::start_root(&root, &["--port", "0"]);
    third.read_until("ready — listening on");
    third.read_until("tls sha256");
    assert!(third.log().contains("config.toml"), "{}", third.log());
    // The backup banner line only exists in a build with the feature.
    #[cfg(feature = "backup")]
    assert!(
        third.log().contains("off ([backup] enabled = false)"),
        "{}",
        third.log()
    );
    third.finish("-TERM");
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn binding_a_specific_or_ipv6_interface_is_reported() {
    let root = temp_root("iface");
    // Unspecified v4: every interface.
    let mut any = Running::start_root(&root, &["--port", "0", "--host", "0.0.0.0"]);
    any.read_until("ready — listening on");
    any.read_until("    bind ");
    assert!(any.log().contains("all interfaces"), "{}", any.log());
    any.finish("-TERM");

    // Loopback v6.
    let mut v6 = Running::start_root(&root, &["--port", "0", "--host", "::1"]);
    v6.read_until("ready — listening on");
    v6.read_until("    bind ");
    assert!(v6.log().contains("loopback only"), "{}", v6.log());
    v6.finish("-TERM");
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn a_second_server_on_the_same_root_is_refused() {
    let root = temp_root("lock");
    let mut first = Running::start_root(&root, &["--port", "0"]);
    first.read_until("ready — listening on");
    // The second instance must refuse to touch the same data root.
    let (status, _, stderr) = run(&root, &["--port", "0"]);
    assert!(!status.success());
    assert!(stderr.contains("another tinydb server"), "{stderr}");
    first.finish("-TERM");
    let _ = std::fs::remove_dir_all(&root);
}

/// A server started under `umask 0777` writes its coverage profile with mode
/// 0000, which the merger cannot read. Give those files back to the user.
#[cfg(unix)]
fn fix_profile_permissions() {
    use std::os::unix::fs::PermissionsExt;
    let Ok(pattern) = std::env::var("LLVM_PROFILE_FILE") else {
        return;
    };
    let dir = Path::new(&pattern)
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf();
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().is_some_and(|e| e == "profraw") {
            let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
        }
    }
}

#[cfg(unix)]
#[tokio::test]
async fn a_database_that_cannot_be_initialised_is_reported_and_removed() {
    use tinydb_proto_lib::{Request, Response, decode_response, encode_request};
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpStream;

    let root = temp_root("umask");
    // First boot (normal umask) creates users.db and the certificate.
    let mut first = Running::start_root(
        &root,
        &["--port", "0", "--bootstrap-admin", "root:password"],
    );
    first.read_until("ready — listening on");
    first.finish("-TERM");

    // Second boot with a hostile umask: every file the server creates from now
    // on is mode 0000, so `db_create` cannot open the file it just reserved.
    let script = format!("umask 0777; exec {} --port 0 --no-config", bin());
    let mut cmd = Command::new("sh");
    cmd.arg("-c").arg(script).env("TINYDB_ROOT", &root);
    let mut srv = Running::start(&mut cmd, &[]);
    let ready = srv.read_until("ready — listening on");
    let addr = ready
        .trim()
        .rsplit(' ')
        .next()
        .unwrap_or_default()
        .to_string();
    srv.read_until("tls sha256");

    // Talk to it like a real client.
    let cert_pem = std::fs::read(root.join("certs/cert.pem")).unwrap();
    let mut store = rustls::RootCertStore::empty();
    for cert in rustls_pemfile::certs(&mut cert_pem.as_slice()) {
        store.add(cert.unwrap()).unwrap();
    }
    let tls_config = std::sync::Arc::new(
        rustls::ClientConfig::builder()
            .with_root_certificates(store)
            .with_no_client_auth(),
    );
    let tcp = TcpStream::connect(addr).await.unwrap();
    let name = rustls_pki_types::ServerName::try_from("tinydb").unwrap();
    let tls = tokio_rustls::TlsConnector::from(tls_config)
        .connect(name, tcp)
        .await
        .expect("TLS handshake");
    // The channel binding both sides export from this session.
    let binding = tls
        .get_ref()
        .1
        .export_keying_material([0u8; 32], tinydb_proto_lib::scram::EXPORTER_LABEL, None)
        .unwrap();
    let (reader, mut writer) = tokio::io::split(tls);
    let mut reader = BufReader::new(reader);
    let mut line = String::new();

    // Two steps: fetch the challenge, answer it with a proof. No password.
    use tinydb_proto_lib::scram::{self, KdfParams, Prover};
    async fn ask(
        writer: &mut tokio::io::WriteHalf<tokio_rustls::client::TlsStream<TcpStream>>,
        reader: &mut BufReader<tokio::io::ReadHalf<tokio_rustls::client::TlsStream<TcpStream>>>,
        req: &Request,
    ) -> Response {
        writer
            .write_all(encode_request(req).unwrap().as_bytes())
            .await
            .unwrap();
        let mut line = String::new();
        reader.read_line(&mut line).await.unwrap();
        decode_response(line.trim_end()).unwrap()
    }
    let client_nonce = scram::random_nonce();
    let mut start = Request::new("login");
    start.id = 1;
    start.username = Some("root".to_string());
    start.client_nonce = Some(scram::b64(&client_nonce));
    let challenge = ask(&mut writer, &mut reader, &start).await.auth.unwrap();

    let prover = Prover::new(
        "password",
        &scram::unb64(&challenge.salt).unwrap(),
        KdfParams {
            m_kib: challenge.m_kib,
            t: challenge.t,
            p: challenge.p,
        },
    )
    .unwrap();
    let server_nonce = scram::unb64(&challenge.server_nonce).unwrap();
    let proof = prover.prove(&scram::transcript(
        scram::Purpose::Login,
        "root",
        &client_nonce,
        &server_nonce,
        &binding,
    ));
    let mut prove = Request::new("login");
    prove.id = 2;
    prove.username = Some("root".to_string());
    prove.client_proof = Some(scram::b64(&proof.client_proof));
    prove.server_nonce = Some(challenge.server_nonce.clone());
    let logged_in = ask(&mut writer, &mut reader, &prove).await;
    assert!(logged_in.ok, "{logged_in:?}");
    assert_eq!(
        logged_in.server_proof.as_deref(),
        Some(scram::b64(&proof.server_signature).as_str()),
        "the client authenticates the server"
    );

    let mut create = Request::new("db_create");
    create.id = 3;
    create.db = Some("shop".to_string());
    writer
        .write_all(encode_request(&create).unwrap().as_bytes())
        .await
        .unwrap();
    line.clear();
    reader.read_line(&mut line).await.unwrap();
    let resp: Response = decode_response(line.trim_end()).unwrap();
    assert!(!resp.ok, "the file cannot be opened: {resp:?}");
    assert!(
        resp.error.unwrap().contains("could not initialise"),
        "the failure names the database"
    );
    // The unusable file is cleaned up, so the name stays usable.
    assert!(!root.join("dbs/shop.db").exists());

    drop(writer);
    drop(reader);
    let log = srv.finish("-TERM");
    assert!(log.contains("stopped."), "{log}");
    fix_profile_permissions();
    let _ = std::fs::remove_dir_all(&root);
}
