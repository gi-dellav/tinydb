//! Token-file tests. They live in their own process because `Tokens::load`
//! goes through `Store::open()`, which reads the process environment.

use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

use tinydb_mcp::auth::{Auth, Tokens};
use tinydb_mcp::session::Identity;

/// One throwaway store for the whole binary: `TINYDB_ROOT` is process-wide.
fn store_root() -> &'static Path {
    static ROOT: OnceLock<PathBuf> = OnceLock::new();
    ROOT.get_or_init(|| {
        let dir = std::env::temp_dir().join(format!("tinydb-mcp-tokens-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("client.toml"),
            "default = \"prod\"\n\n\
             [servers.prod]\nhost = \"127.0.0.1\"\nport = 4777\n\
             user = \"alice\"\npassword = \"s3cret\"\n\n\
             [servers.nopass]\nhost = \"127.0.0.1\"\nport = 4777\nuser = \"bob\"\n",
        )
        .unwrap();
        // SAFETY: the file store is selected before any test reads it, and
        // this process touches no keyring.
        unsafe {
            std::env::set_var("TINYDB_ROOT", &dir);
            std::env::set_var("TINYDB_CLIENT_STORE", "file");
        }
        dir
    })
}

fn token_file(tag: &str, contents: &str) -> PathBuf {
    let path = store_root().join(format!("{tag}.json"));
    std::fs::write(&path, contents).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    path
}

#[test]
fn a_token_resolves_to_the_saved_profile() {
    let path = token_file(
        "ok",
        r#"{"tokens": {"tok-a-0123456789abcdef0123456789abcdef": "prod"}}"#,
    );
    let tokens = Tokens::load(&path).unwrap();

    assert_eq!(tokens.len(), 1);
    assert!(!tokens.is_empty());
    assert_eq!(
        tokens.resolve("tok-a-0123456789abcdef0123456789abcdef"),
        Some(Identity {
            user: "alice".into(),
            password: "s3cret".into()
        })
    );
    assert_eq!(
        tokens.resolve("tok-a-0123456789abcdef0123456789abcdef "),
        tokens.resolve("tok-a-0123456789abcdef0123456789abcdef"),
        "trimmed"
    );
    assert_eq!(
        tokens.resolve("tok-b-0123456789abcdef0123456789abcdef"),
        None,
        "unknown token"
    );
    assert_eq!(tokens.resolve(""), None);
    assert_eq!(
        tokens.resolve("tok-a-0123456789abcdef0123456789ab"),
        None,
        "a prefix is not a token"
    );
}

#[test]
fn an_unknown_profile_names_the_command_that_fixes_it() {
    let path = token_file(
        "unknown-profile",
        r#"{"tokens": {"tok-a-0123456789abcdef0123456789abcdef": "nope"}}"#,
    );
    let err = format!("{:#}", Tokens::load(&path).unwrap_err());
    assert!(err.contains("unknown server 'nope'"), "{err}");
    assert!(err.contains("tinydb-cli server add"), "{err}");
    assert!(
        err.contains("unknown-profile.json"),
        "names the file: {err}"
    );
}

#[test]
fn a_profile_without_a_password_is_refused() {
    let path = token_file(
        "nopass",
        r#"{"tokens": {"tok-a-0123456789abcdef0123456789abcdef": "nopass"}}"#,
    );
    let err = format!("{:#}", Tokens::load(&path).unwrap_err());
    assert!(err.contains("has no password"), "{err}");
}

#[test]
fn an_empty_or_missing_token_file_is_an_error() {
    let path = token_file("empty", r#"{"tokens": {}}"#);
    let err = format!("{:#}", Tokens::load(&path).unwrap_err());
    assert!(err.contains("lists no tokens"), "{err}");

    let missing = store_root().join("not-there.json");
    assert!(Tokens::load(&missing).is_err());

    let path = token_file("bad", "not json at all");
    assert!(Tokens::load(&path).is_err());
}

#[cfg(unix)]
#[test]
fn a_world_readable_token_file_is_refused() {
    use std::os::unix::fs::PermissionsExt;
    let path = token_file(
        "perms",
        r#"{"tokens": {"tok-a-0123456789abcdef0123456789abcdef": "prod"}}"#,
    );
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();

    let err = format!("{:#}", Tokens::load(&path).unwrap_err());
    assert!(err.contains("readable by other users"), "{err}");
    assert!(err.contains("chmod 600"), "{err}");
}

#[test]
fn a_token_written_with_stray_spaces_is_still_a_token() {
    let path = token_file(
        "trim",
        r#"{"tokens": {"  tok-a-0123456789abcdef0123456789abcdef  ": "prod"}}"#,
    );
    let tokens = Tokens::load(&path).unwrap();
    assert_eq!(
        tokens
            .resolve("tok-a-0123456789abcdef0123456789abcdef")
            .map(|i| i.user),
        Some("alice".into())
    );
    assert_eq!(
        tokens
            .resolve(" tok-a-0123456789abcdef0123456789abcdef ")
            .map(|i| i.user),
        Some("alice".into())
    );
}

#[test]
fn editing_the_token_file_takes_effect_without_a_restart() {
    let path = token_file(
        "reload",
        r#"{"tokens": {"tok-a-0123456789abcdef0123456789abcdef": "prod"}}"#,
    );
    let tokens = Tokens::load(&path).unwrap();
    assert!(
        tokens
            .resolve("tok-a-0123456789abcdef0123456789abcdef")
            .is_some()
    );
    assert!(
        tokens
            .resolve("tok-b-0123456789abcdef0123456789abcdef")
            .is_none()
    );

    // A token added to the file works on the next request.
    std::fs::write(&path, r#"{"tokens": {"tok-a-0123456789abcdef0123456789abcdef": "prod", "tok-b-0123456789abcdef0123456789abcdef": "prod"}}"#).unwrap();
    assert!(
        tokens
            .resolve("tok-b-0123456789abcdef0123456789abcdef")
            .is_some(),
        "the new token was picked up"
    );
    assert_eq!(tokens.len(), 2);

    // Deleting a line revokes that client, without restarting the server.
    std::fs::write(
        &path,
        r#"{"tokens": {"tok-b-0123456789abcdef0123456789abcdef": "prod"}}"#,
    )
    .unwrap();
    assert!(
        tokens
            .resolve("tok-a-0123456789abcdef0123456789abcdef")
            .is_none(),
        "the deleted token is gone"
    );
    assert!(
        tokens
            .resolve("tok-b-0123456789abcdef0123456789abcdef")
            .is_some(),
        "the other one still works"
    );
}

#[test]
fn a_token_file_that_disappears_revokes_every_token() {
    let path = token_file(
        "reload-missing",
        r#"{"tokens": {"tok-a-0123456789abcdef0123456789abcdef": "prod"}}"#,
    );
    let tokens = Tokens::load(&path).unwrap();
    assert!(
        tokens
            .resolve("tok-a-0123456789abcdef0123456789abcdef")
            .is_some()
    );

    std::fs::remove_file(&path).unwrap();
    assert!(
        tokens
            .resolve("tok-a-0123456789abcdef0123456789abcdef")
            .is_none(),
        "an unreadable token file must fail closed"
    );

    // Putting it back restores the same token.
    std::fs::write(
        &path,
        r#"{"tokens": {"tok-a-0123456789abcdef0123456789abcdef": "prod"}}"#,
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    assert!(
        tokens
            .resolve("tok-a-0123456789abcdef0123456789abcdef")
            .is_some(),
        "and it recovers"
    );
}

#[test]
fn a_token_file_that_stops_parsing_revokes_every_token() {
    let path = token_file(
        "reload-bad",
        r#"{"tokens": {"tok-a-0123456789abcdef0123456789abcdef": "prod"}}"#,
    );
    let tokens = Tokens::load(&path).unwrap();
    assert!(
        tokens
            .resolve("tok-a-0123456789abcdef0123456789abcdef")
            .is_some()
    );

    std::fs::write(&path, "not json at all, not even close").unwrap();
    assert!(
        tokens
            .resolve("tok-a-0123456789abcdef0123456789abcdef")
            .is_none(),
        "a file we cannot trust grants nothing"
    );
    assert_eq!(tokens.len(), 0);
}

#[test]
fn debug_output_never_contains_a_token() {
    let path = token_file(
        "debug",
        r#"{"tokens": {"tok-secret-0123456789abcdef01234567": "prod"}}"#,
    );
    let auth = Auth::Token(Arc::new(Tokens::load(&path).unwrap()));

    let text = format!("{auth:?}");
    assert!(text.contains("1 tokens"), "{text}");
    assert!(
        !text.contains("tok-secret-0123456789abcdef01234567"),
        "{text}"
    );
    assert_eq!(format!("{:?}", Auth::Password), "Auth::Password");
}

/// A `(mtime, length)` stamp can repeat: a rewrite inside the same timestamp
/// tick, or one that keeps the length. A revocation noticed only sometimes is
/// a revoked token that still works, so the file's bytes are what is compared.
#[test]
fn a_same_length_rewrite_with_the_same_mtime_still_revokes() {
    let a = "tok-a-0123456789abcdef0123456789abcdef";
    let b = "tok-b-0123456789abcdef0123456789abcdef";
    let before = format!(r#"{{"tokens": {{"{a}": "prod"}}}}"#);
    let after = format!(r#"{{"tokens": {{"{b}": "prod"}}}}"#);
    assert_eq!(
        before.len(),
        after.len(),
        "the fixture must keep the length"
    );

    let path = token_file("same-stat", &before);
    let mtime = std::fs::metadata(&path).unwrap().modified().unwrap();
    let tokens = Tokens::load(&path).unwrap();
    assert!(tokens.resolve(a).is_some());

    // Rewrite with the same length and put the timestamp back, which is what a
    // `cp -p` or a fast editor can produce.
    std::fs::write(&path, &after).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let f = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
    f.set_times(std::fs::FileTimes::new().set_modified(mtime))
        .unwrap();
    drop(f);

    assert!(tokens.resolve(a).is_none(), "the old token is gone");
    assert!(tokens.resolve(b).is_some(), "the new one works");
}
