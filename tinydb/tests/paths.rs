//! Tests moved out of `tinydb::paths`.

use std::path::PathBuf;

#[cfg(unix)]
use tinydb::paths::restrict;
#[cfg(feature = "backup")]
use tinydb::paths::validate_backup_id;
use tinydb::paths::{TinyPaths, validate_db_name};

#[test]
fn valid_names() {
    for n in ["shop", "#secrets", "~public", "#users", "my-db_1", "a.b"] {
        assert!(validate_db_name(n).is_ok(), "{n}");
    }
}

#[test]
fn invalid_names() {
    for n in [
        "", "../evil", "a/b", "a\\b", "..", "foo;bar", "foo bar", ".hidden", "/abs",
    ] {
        assert!(validate_db_name(n).is_err(), "{n}");
    }
}

#[test]
fn users_alias_maps_to_users_db() {
    let p = TinyPaths::from_root(PathBuf::from("/tmp/x"));
    assert_eq!(
        p.db_path("#users").unwrap(),
        PathBuf::from("/tmp/x/users.db")
    );
    assert_eq!(
        p.db_path("shop").unwrap(),
        PathBuf::from("/tmp/x/dbs/shop.db")
    );
    // `#`/`~` prefixes are kept literally in the filename
    assert_eq!(p.db_path("#s").unwrap(), PathBuf::from("/tmp/x/dbs/#s.db"));
}

#[test]
fn resolve_honours_the_root_env_var_and_falls_back_to_home() {
    let root = std::env::temp_dir().join(format!(
        "tinydb-resolve-{}-{}",
        std::process::id(),
        rand::random::<u64>()
    ));
    // The env var wins over the home directory.
    let from_env = TinyPaths::resolve_from(
        Some(root.display().to_string()),
        Some(PathBuf::from("/home/x")),
    )
    .unwrap();
    assert_eq!(from_env.root, root);
    // No override: the home directory's `.tinydb` is the root.
    let from_home = TinyPaths::resolve_from(None, Some(PathBuf::from("/home/x"))).unwrap();
    assert_eq!(from_home.root, PathBuf::from("/home/x/.tinydb"));
    // Without either input there is no root to fall back to.
    assert!(TinyPaths::resolve_from(None, None).is_err());
}

#[test]
fn names_longer_than_64_chars_are_rejected() {
    let long = "a".repeat(65);
    assert!(validate_db_name(&long).is_err());
    #[cfg(feature = "backup")]
    assert!(validate_backup_id(&long).is_err());
}

#[cfg(unix)]
#[test]
fn ensure_dirs_restricts_an_existing_key_file() {
    use std::os::unix::fs::PermissionsExt;
    let root = std::env::temp_dir().join(format!(
        "tinydb-keyperm-{}-{}",
        std::process::id(),
        rand::random::<u64>()
    ));
    let p = TinyPaths::from_root(root.clone());
    std::fs::create_dir_all(&p.certs_dir).unwrap();
    std::fs::write(&p.key_file, b"key").unwrap();
    std::fs::set_permissions(&p.key_file, std::fs::Permissions::from_mode(0o644)).unwrap();
    p.ensure_dirs().unwrap();
    let mode = std::fs::metadata(&p.key_file).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "the private key is owner-only");
    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(unix)]
#[test]
fn restrict_reports_an_unusable_path() {
    let missing = std::env::temp_dir().join(format!(
        "tinydb-no-such-path-{}-{}",
        std::process::id(),
        rand::random::<u64>()
    ));
    assert!(restrict(&missing, 0o600).is_err());
}

#[cfg(unix)]
#[test]
fn ensure_dirs_locks_everything_down_to_the_server_user() {
    use std::os::unix::fs::PermissionsExt;
    let root = std::env::temp_dir().join(format!(
        "tinydb-perm-{}-{}",
        std::process::id(),
        rand::random::<u64>()
    ));
    let _ = std::fs::remove_dir_all(&root);
    // A root created with the usual umask must be tightened, not left alone.
    std::fs::create_dir_all(&root).unwrap();
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o755)).unwrap();

    let p = TinyPaths::from_root(root.clone());
    p.ensure_dirs().unwrap();
    for dir in [&root, &p.dbs_dir, &p.certs_dir] {
        let mode = std::fs::metadata(dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700, "{}", dir.display());
    }

    let users = root.join("users.db");
    std::fs::write(&users, b"x").unwrap();
    restrict(&users, 0o600).unwrap();
    let mode = std::fs::metadata(&users).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(feature = "backup")]
#[test]
fn backup_paths_stay_inside_the_backups_dir() {
    let p = TinyPaths::from_root(PathBuf::from("/tmp/x"));
    assert_eq!(
        p.backup_path("#users", "b1").unwrap(),
        PathBuf::from("/tmp/x/backups/#users/b1.db")
    );
    assert_eq!(
        p.backup_path("shop", "1700000000-0").unwrap(),
        PathBuf::from("/tmp/x/backups/shop/1700000000-0.db")
    );
    // A client-chosen id can never point outside the backups directory.
    for bad in ["", "..", "../../etc/passwd", "a/b", "a.b", "a b"] {
        assert!(validate_backup_id(bad).is_err(), "{bad}");
    }
}
