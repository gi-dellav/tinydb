//! Tests moved out of `tinydb::users`.

use tinydb::config::DbConfig;
use tinydb::users::{
    Access, Role, access_for, create_user_direct, hash_password, open_users_db, random_password,
    user_count, verify_login, verify_password,
};

#[test]
fn access_matrix() {
    use Access::*;
    // admin: everything allowed
    assert_eq!(access_for("#users", Role::Admin), Allow);
    assert_eq!(access_for("#s", Role::Admin), Allow);
    assert_eq!(access_for("~p", Role::Admin), Allow);
    assert_eq!(access_for("shop", Role::Admin), Allow);
    // standard
    assert_eq!(access_for("#users", Role::Standard), Deny);
    assert_eq!(access_for("#s", Role::Standard), Deny);
    assert_eq!(access_for("~p", Role::Standard), ReadOnly);
    assert_eq!(access_for("shop", Role::Standard), Allow);
}

#[test]
fn hash_and_verify_roundtrip() {
    let h = hash_password("secret").unwrap();
    assert!(verify_password("secret", &h));
    assert!(!verify_password("wrong", &h));
}

#[test]
fn role_names_round_trip() {
    assert_eq!(Role::parse("Admin"), Some(Role::Admin));
    assert_eq!(Role::parse("Standard"), Some(Role::Standard));
    assert_eq!(Role::parse("admin"), None);
    assert_eq!(Role::parse(""), None);
    assert_eq!(Role::Admin.as_str(), "Admin");
    assert_eq!(Role::Standard.as_str(), "Standard");
    assert!(Role::Admin.is_admin());
    assert!(!Role::Standard.is_admin());
}

#[test]
fn verify_password_rejects_a_corrupt_hash() {
    assert!(!verify_password("secret", "this is not a phc hash"));
}

fn temp_dir(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "tinydb-users-{tag}-{}-{}",
        std::process::id(),
        rand::random::<u64>()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn users_db_roundtrip_and_login() {
    let dir = temp_dir("login");
    let path = dir.join("users.db");
    let cfg = DbConfig::default();
    // Opening creates the schema; an empty users table counts as 0.
    assert_eq!(user_count(&path, &cfg).unwrap(), 0);
    create_user_direct(&path, &cfg, "root", "pw", Role::Admin).unwrap();
    create_user_direct(&path, &cfg, "bob", "pw2", Role::Standard).unwrap();
    assert_eq!(user_count(&path, &cfg).unwrap(), 2);
    assert_eq!(verify_login(&path, "root", "pw"), Some(Role::Admin));
    assert_eq!(verify_login(&path, "bob", "pw2"), Some(Role::Standard));
    assert_eq!(verify_login(&path, "bob", "wrong"), None);
    assert_eq!(verify_login(&path, "ghost", "pw"), None);
    // A missing users.db is an unknown user, not a crash.
    assert_eq!(verify_login(&dir.join("absent.db"), "root", "pw"), None);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn random_password_is_alphanumeric_and_sized() {
    let pw = random_password(20);
    assert_eq!(pw.len(), 20);
    assert!(pw.chars().all(|c| c.is_ascii_alphanumeric()));
    assert_ne!(pw, random_password(20), "passwords are random");
}

#[test]
fn open_users_db_reports_an_unusable_path() {
    let dir = temp_dir("unusable");
    let file = dir.join("not-a-dir");
    std::fs::write(&file, b"x").unwrap();
    // Parent "not-a-dir" is a regular file: mkdir must fail, not panic.
    assert!(open_users_db(&file.join("users.db"), &DbConfig::default()).is_err());
    let _ = std::fs::remove_dir_all(&dir);
}
