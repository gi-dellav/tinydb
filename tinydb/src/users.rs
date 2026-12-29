use tinydb_proto_lib::scram::{self, KdfParams, Verifier};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Standard,
    Admin,
}

impl Role {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "Standard" => Some(Role::Standard),
            "Admin" => Some(Role::Admin),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Role::Standard => "Standard",
            Role::Admin => "Admin",
        }
    }

    pub fn is_admin(&self) -> bool {
        matches!(self, Role::Admin)
    }
}

/// Access policy for a logical db name + role.
///
/// - `#...` (incl. `#users`): admin only, read+write.
/// - `~...`: admin read+write, Standard read-only.
/// - else: everyone read+write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    Allow,
    ReadOnly,
    Deny,
}

pub fn access_for(db: &str, role: Role) -> Access {
    if role.is_admin() {
        return Access::Allow;
    }
    if db.starts_with('#') {
        Access::Deny
    } else if db.starts_with('~') {
        Access::ReadOnly
    } else {
        Access::Allow
    }
}

pub const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS users(
  username TEXT PRIMARY KEY,
  password_hash TEXT NOT NULL,
  role TEXT NOT NULL CHECK(role IN ('Standard','Admin'))
)";

use crate::config::DbConfig;

/// Open (creating if needed) the users DB and ensure schema + pragmas.
pub fn open_users_db(
    path: &std::path::Path,
    config: &DbConfig,
) -> anyhow::Result<rusqlite::Connection> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let conn = rusqlite::Connection::open(path)?;
    config.apply(&conn)?;
    conn.execute_batch(SCHEMA)?;
    Ok(conn)
}

/// Reject a password shorter than the protocol minimum. Every path that stores
/// a password calls this (`passwd`, `users add`, `--bootstrap-admin`,
/// `--reset-password`), so no single one of them is left without the rule.
pub fn check_password(password: &str) -> anyhow::Result<()> {
    if password.chars().count() < tinydb_proto_lib::MIN_PASSWORD_LEN {
        anyhow::bail!(
            "password must be at least {} characters",
            tinydb_proto_lib::MIN_PASSWORD_LEN
        );
    }
    Ok(())
}

/// The stored record for a password: a `scram` verifier (salt, Argon2id cost,
/// StoredKey, ServerKey). Never the password, and nothing that lets the server
/// impersonate the account without guessing.
pub fn hash_password(password: &str) -> anyhow::Result<String> {
    check_password(password)?;
    scram::new_verifier(password).map_err(|e| anyhow::anyhow!("hash password: {e}"))
}

/// Check a password against a stored record (offline paths only: the network
/// login proves the password instead — see `server::op_login`).
pub fn verify_password(password: &str, stored: &str) -> bool {
    Verifier::parse(stored).is_ok_and(|v| v.matches(password))
}

/// The verifier and role for `username`, or `None` when there is no such
/// account (or its record is unreadable: a corrupt row must not authenticate).
///
/// `Verifier::parse` has already refused a record of the wrong shape, salt
/// length or cost range. What is left is the pin: a record is only usable when
/// it carries exactly the cost this server writes. That is what an unknown
/// account is answered with, so a record that differs would show up as a
/// different challenge — a cost no client can pick (a raw `#users` write) must
/// not become an account-enumeration oracle, nor make every later login
/// unmeterable work.
pub fn lookup(users_db: &std::path::Path, username: &str) -> Option<(Verifier, Role)> {
    let conn =
        rusqlite::Connection::open_with_flags(users_db, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .ok()?;
    let (stored, role): (String, String) = conn
        .query_row(
            "SELECT password_hash, role FROM users WHERE username = ?1",
            rusqlite::params![username],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .ok()?;
    let verifier = Verifier::parse(&stored).ok()?;
    if verifier.params != KdfParams::DEFAULT {
        return None;
    }
    Some((verifier, Role::parse(&role)?))
}

/// The role stored for `username`, without touching its verifier: an Admin
/// shortcut has to be decided from the account as it is *now*, not from the
/// role a connection logged in with.
/// A read-only connection to `users.db` kept open between requests.
///
/// The session refresh runs on every authenticated request, and opening SQLite
/// — parse the header, map the WAL index, close — is the expensive part of a
/// one-row lookup. The connection is reused while it still points at the same
/// file: a `db_restore` (or a hand-replaced `users.db`) is a new inode, which is
/// exactly when a cached handle would be reading a file that is no longer there.
pub struct RoleReader {
    path: std::path::PathBuf,
    cached: std::sync::Mutex<Option<(FileId, rusqlite::Connection)>>,
}

/// What makes two paths the same file, so a cached handle knows when to reopen.
#[cfg(unix)]
type FileId = (u64, u64);
#[cfg(not(unix))]
type FileId = (u64, Option<std::time::SystemTime>);

fn file_id(meta: &std::fs::Metadata) -> FileId {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        (meta.dev(), meta.ino())
    }
    #[cfg(not(unix))]
    {
        (meta.len(), meta.modified().ok())
    }
}

impl RoleReader {
    pub fn new(path: std::path::PathBuf) -> Self {
        Self {
            path,
            cached: std::sync::Mutex::new(None),
        }
    }

    /// Drop the cached connection. An admin op that replaces `users.db` calls
    /// this first: on Windows an open handle blocks the rename it does, and on
    /// every platform the handle would afterwards point at the old file.
    pub fn release(&self) {
        *self.cached.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }

    /// The account's role, or `None` when there is no such row (or the table
    /// cannot be read). Blocking: callers run it off the async executor.
    pub fn role_of(&self, username: &str) -> Option<Role> {
        let id = file_id(&std::fs::metadata(&self.path).ok()?);
        let mut cached = self.cached.lock().unwrap_or_else(|e| e.into_inner());
        if cached.as_ref().is_none_or(|(known, _)| *known != id) {
            let conn = rusqlite::Connection::open_with_flags(
                &self.path,
                rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
            )
            .ok()?;
            let _ = conn.busy_timeout(std::time::Duration::from_secs(5));
            *cached = Some((id, conn));
        }
        let (_, conn) = cached.as_ref()?;
        let role: String = conn
            .query_row(
                "SELECT role FROM users WHERE username = ?1",
                rusqlite::params![username],
                |row| row.get(0),
            )
            .ok()?;
        Role::parse(&role)
    }
}

/// What the server answers to step 1 of a login. For an account that does not
/// exist it still answers with a salt — `scram::fake_salt` of the server secret
/// — so the reply cannot be told apart from a real one and the exchange cannot
/// be used to list accounts.
pub fn challenge(users_db: &std::path::Path, secret: &[u8; 32], username: &str) -> Challenge {
    match lookup(users_db, username) {
        Some((verifier, role)) => Challenge {
            salt: verifier.salt.clone(),
            params: verifier.params,
            verifier: Some(verifier),
            role: Some(role),
        },
        None => Challenge {
            salt: scram::fake_salt(secret, username),
            params: KdfParams::DEFAULT,
            verifier: None,
            role: None,
        },
    }
}

pub struct Challenge {
    pub salt: Vec<u8>,
    pub params: KdfParams,
    /// `None` when the username is unknown: step 2 then fails like a wrong
    /// password, after the same work.
    pub verifier: Option<Verifier>,
    pub role: Option<Role>,
}

/// Verify a username/password against users.db, the direct way. Used offline
/// and by tests; the wire protocol proves the password instead.
pub fn verify_login(users_db: &std::path::Path, username: &str, password: &str) -> Option<Role> {
    let (verifier, role) = lookup(users_db, username)?;
    verifier.matches(password).then_some(role)
}

/// The server's per-install secret for [`challenge`]'s fake salts: 32 random
/// bytes in `<root>/auth.key` (0600), created on first boot. Stable across
/// restarts — a salt that moved would be an account oracle — and never
/// derivable from anything public.
pub fn load_or_create_secret(path: &std::path::Path) -> anyhow::Result<[u8; 32]> {
    if let Ok(bytes) = crate::paths::read_secret(path) {
        if let Ok(secret) = <[u8; 32]>::try_from(bytes.as_slice()) {
            return Ok(secret);
        }
        anyhow::bail!("{} must hold 32 bytes", path.display());
    }
    let secret: [u8; 32] = scram::random_bytes(32).try_into().expect("32 bytes");
    crate::tls::write_private(path, &secret)?;
    Ok(secret)
}

/// Number of users in users.db (for bootstrap check).
pub fn user_count(users_db: &std::path::Path, config: &DbConfig) -> anyhow::Result<i64> {
    let conn = open_users_db(users_db, config)?;
    let n: i64 = conn.query_row("SELECT COUNT(*) FROM users", [], |r| r.get(0))?;
    Ok(n)
}

/// Insert a user directly (used for bootstrap + tests).
pub fn create_user_direct(
    users_db: &std::path::Path,
    config: &DbConfig,
    username: &str,
    password: &str,
    role: Role,
) -> anyhow::Result<()> {
    let conn = open_users_db(users_db, config)?;
    let hash = hash_password(password)?;
    conn.execute(
        "INSERT INTO users(username, password_hash, role) VALUES(?1, ?2, ?3)",
        rusqlite::params![username, hash, role.as_str()],
    )?;
    Ok(())
}

/// Replace a user's password (bootstrap reset, run as the server account).
/// Fails when the name is unknown, so a typo never looks like a success.
pub fn set_password_direct(
    users_db: &std::path::Path,
    config: &DbConfig,
    username: &str,
    password: &str,
) -> anyhow::Result<()> {
    let conn = open_users_db(users_db, config)?;
    let hash = hash_password(password)?;
    let changed = conn.execute(
        "UPDATE users SET password_hash = ?1 WHERE username = ?2",
        rusqlite::params![hash, username],
    )?;
    if changed == 0 {
        anyhow::bail!("no such user '{username}'");
    }
    Ok(())
}

/// Generate a random alphanumeric password for bootstrap.
pub fn random_password(len: usize) -> String {
    use rand::RngExt;
    const ALPHABET: &[u8] = b"abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    let mut rng = rand::rng();
    (0..len)
        .map(|_| {
            let i = rng.random_range(0..ALPHABET.len());
            ALPHABET[i] as char
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_db(tag: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!(
            "tinydb-users-{}-{tag}-{}.db",
            std::process::id(),
            rand::random::<u64>()
        ))
    }

    #[test]
    fn set_password_direct_replaces_the_hash() {
        let path = temp_db("set");
        let config = DbConfig::default();
        create_user_direct(&path, &config, "bob", "first-password", Role::Standard).unwrap();
        assert!(verify_login(&path, "bob", "first-password").is_some());

        set_password_direct(&path, &config, "bob", "second-password").unwrap();
        assert!(verify_login(&path, "bob", "first-password").is_none());
        assert_eq!(
            verify_login(&path, "bob", "second-password"),
            Some(Role::Standard),
            "the role survives a reset"
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn an_unknown_account_still_gets_a_challenge() {
        let path = temp_db("challenge");
        let config = DbConfig::default();
        create_user_direct(&path, &config, "bob", "first-password", Role::Standard).unwrap();
        let secret = [3u8; 32];

        // A real account: its own salt, its verifier, its role.
        let known = challenge(&path, &secret, "bob");
        assert_eq!(known.role, Some(Role::Standard));
        assert!(known.verifier.is_some());
        assert!(known.params.is_within_bounds());

        // An unknown one: a salt all the same, and the same answer twice, so
        // counting accounts from the salt is not possible.
        let ghost = challenge(&path, &secret, "ghost");
        assert!(ghost.verifier.is_none() && ghost.role.is_none());
        assert_eq!(ghost.salt, challenge(&path, &secret, "ghost").salt);
        assert_eq!(ghost.salt.len(), tinydb_proto_lib::scram::SALT_LEN);
        assert_ne!(ghost.salt, known.salt);
        assert_eq!(ghost.params, tinydb_proto_lib::scram::KdfParams::DEFAULT);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn a_corrupt_record_never_authenticates() {
        let path = temp_db("corrupt");
        let config = DbConfig::default();
        create_user_direct(&path, &config, "bob", "first-password", Role::Admin).unwrap();
        {
            let conn = open_users_db(&path, &config).unwrap();
            conn.execute(
                "UPDATE users SET password_hash = 'garbage' WHERE username = 'bob'",
                [],
            )
            .unwrap();
        }
        assert!(verify_login(&path, "bob", "first-password").is_none());
        let ch = challenge(&path, &[0u8; 32], "bob");
        assert!(ch.verifier.is_none(), "an unreadable record is no record");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn the_auth_secret_is_created_once_and_reused() {
        let path = temp_db("secret");
        let first = load_or_create_secret(&path).unwrap();
        let second = load_or_create_secret(&path).unwrap();
        assert_eq!(first, second, "a salt oracle would be a moving secret");
        let bytes = std::fs::read(&path).unwrap();
        assert_eq!(bytes.len(), 32);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600, "the secret is owner-only");
        }
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn the_role_reader_follows_a_replaced_users_db() {
        let path = temp_db("role-reader");
        let config = DbConfig::default();
        create_user_direct(&path, &config, "bob", "first-password", Role::Standard).unwrap();
        let reader = RoleReader::new(path.clone());
        assert_eq!(reader.role_of("bob"), Some(Role::Standard));
        assert_eq!(reader.role_of("nobody"), None);

        // What `db_restore` does: release the handle, then rename a new file
        // into place. The next lookup has to read the file that is there now.
        let staged = temp_db("role-reader-staged");
        reader.release();
        create_user_direct(&staged, &config, "bob", "first-password", Role::Admin).unwrap();
        std::fs::rename(&staged, &path).unwrap();
        assert_eq!(reader.role_of("bob"), Some(Role::Admin));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn set_password_direct_refuses_an_unknown_user() {
        let path = temp_db("unknown");
        let config = DbConfig::default();
        create_user_direct(&path, &config, "bob", "first-password", Role::Standard).unwrap();
        let err = set_password_direct(&path, &config, "ghost", "second-password").unwrap_err();
        assert!(err.to_string().contains("no such user"), "{err}");
        let _ = std::fs::remove_file(&path);
    }
}
