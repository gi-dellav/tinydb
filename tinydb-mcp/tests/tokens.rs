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
    let path = token_file("ok", r#"{"tokens": {"tok-a": "prod"}}"#);
    let tokens = Tokens::load(&path).unwrap();

    assert_eq!(tokens.len(), 1);
    assert!(!tokens.is_empty());
    assert_eq!(
        tokens.resolve("tok-a"),
        Some(Identity {
            user: "alice".into(),
            password: "s3cret".into()
        })
    );
    assert_eq!(tokens.resolve("tok-a "), tokens.resolve("tok-a"), "trimmed");
    assert_eq!(tokens.resolve("tok-b"), None, "unknown token");
    assert_eq!(tokens.resolve(""), None);
    assert_eq!(tokens.resolve("tok"), None, "a prefix is not a token");
}

#[test]
fn an_unknown_profile_names_the_command_that_fixes_it() {
    let path = token_file("unknown-profile", r#"{"tokens": {"tok-a": "nope"}}"#);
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
    let path = token_file("nopass", r#"{"tokens": {"tok-a": "nopass"}}"#);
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
    let path = token_file("perms", r#"{"tokens": {"tok-a": "prod"}}"#);
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();

    let err = format!("{:#}", Tokens::load(&path).unwrap_err());
    assert!(err.contains("readable by other users"), "{err}");
    assert!(err.contains("chmod 600"), "{err}");
}

#[test]
fn a_token_written_with_stray_spaces_is_still_a_token() {
    let path = token_file("trim", r#"{"tokens": {"  tok-a  ": "prod"}}"#);
    let tokens = Tokens::load(&path).unwrap();
    assert_eq!(
        tokens.resolve("tok-a").map(|i| i.user),
        Some("alice".into())
    );
    assert_eq!(
        tokens.resolve(" tok-a ").map(|i| i.user),
        Some("alice".into())
    );
}

#[test]
fn editing_the_token_file_takes_effect_without_a_restart() {
    let path = token_file("reload", r#"{"tokens": {"tok-a": "prod"}}"#);
    let tokens = Tokens::load(&path).unwrap();
    assert!(tokens.resolve("tok-a").is_some());
    assert!(tokens.resolve("tok-b").is_none());

    // A token added to the file works on the next request.
    std::fs::write(&path, r#"{"tokens": {"tok-a": "prod", "tok-b": "prod"}}"#).unwrap();
    assert!(
        tokens.resolve("tok-b").is_some(),
        "the new token was picked up"
    );
    assert_eq!(tokens.len(), 2);

    // Deleting a line revokes that client, without restarting the server.
    std::fs::write(&path, r#"{"tokens": {"tok-b": "prod"}}"#).unwrap();
    assert!(
        tokens.resolve("tok-a").is_none(),
        "the deleted token is gone"
    );
    assert!(
        tokens.resolve("tok-b").is_some(),
        "the other one still works"
    );
}

#[test]
fn a_token_file_that_disappears_revokes_every_token() {
    let path = token_file("reload-missing", r#"{"tokens": {"tok-a": "prod"}}"#);
    let tokens = Tokens::load(&path).unwrap();
    assert!(tokens.resolve("tok-a").is_some());

    std::fs::remove_file(&path).unwrap();
    assert!(
        tokens.resolve("tok-a").is_none(),
        "an unreadable token file must fail closed"
    );

    // Putting it back restores the same token.
    std::fs::write(&path, r#"{"tokens": {"tok-a": "prod"}}"#).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    assert!(tokens.resolve("tok-a").is_some(), "and it recovers");
}

#[test]
fn a_token_file_that_stops_parsing_revokes_every_token() {
    let path = token_file("reload-bad", r#"{"tokens": {"tok-a": "prod"}}"#);
    let tokens = Tokens::load(&path).unwrap();
    assert!(tokens.resolve("tok-a").is_some());

    std::fs::write(&path, "not json at all, not even close").unwrap();
    assert!(
        tokens.resolve("tok-a").is_none(),
        "a file we cannot trust grants nothing"
    );
    assert_eq!(tokens.len(), 0);
}

#[test]
fn debug_output_never_contains_a_token() {
    let path = token_file("debug", r#"{"tokens": {"tok-secret": "prod"}}"#);
    let auth = Auth::Token(Arc::new(Tokens::load(&path).unwrap()));

    let text = format!("{auth:?}");
    assert!(text.contains("1 tokens"), "{text}");
    assert!(!text.contains("tok-secret"), "{text}");
    assert_eq!(format!("{:?}", Auth::Password), "Auth::Password");
}
