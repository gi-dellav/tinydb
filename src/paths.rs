use std::path::PathBuf;

/// All on-disk locations for the server, rooted at `~/.tinydb`
/// (overridable via `TINYDB_ROOT` env var, mainly for tests).
#[derive(Debug, Clone)]
pub struct TinyPaths {
    pub root: PathBuf,
    pub users_db: PathBuf,
    pub dbs_dir: PathBuf,
    pub certs_dir: PathBuf,
    pub cert_file: PathBuf,
    pub key_file: PathBuf,
    /// `<root>/backups/<db>/<id>.db` — only when the `backup` feature is on.
    #[cfg(feature = "backup")]
    pub backups_dir: PathBuf,
}

impl TinyPaths {
    pub fn resolve() -> anyhow::Result<Self> {
        if let Ok(root) = std::env::var("TINYDB_ROOT") {
            return Ok(Self::from_root(PathBuf::from(root)));
        }
        let home = dirs::home_dir().ok_or_else(|| anyhow::anyhow!("cannot resolve home dir"))?;
        Ok(Self::from_root(home.join(".tinydb")))
    }

    pub fn from_root(root: PathBuf) -> Self {
        let users_db = root.join("users.db");
        let dbs_dir = root.join("dbs");
        let certs_dir = root.join("certs");
        let cert_file = certs_dir.join("cert.pem");
        let key_file = certs_dir.join("key.pem");
        Self {
            root: root.clone(),
            users_db,
            dbs_dir,
            certs_dir,
            cert_file,
            key_file,
            #[cfg(feature = "backup")]
            backups_dir: root.join("backups"),
        }
    }

    /// Create the data root and its subdirectories, then restrict them to the
    /// server user: `users.db` holds password hashes and every database file
    /// lives here, so nothing below `<root>` may be readable or traversable by
    /// another account (the open-time umask usually leaves 0755/0644).
    pub fn ensure_dirs(&self) -> anyhow::Result<()> {
        std::fs::create_dir_all(&self.dbs_dir)?;
        std::fs::create_dir_all(&self.certs_dir)?;
        #[cfg(feature = "backup")]
        std::fs::create_dir_all(&self.backups_dir)?;
        restrict(&self.root, 0o700)?;
        restrict(&self.dbs_dir, 0o700)?;
        restrict(&self.certs_dir, 0o700)?;
        #[cfg(feature = "backup")]
        restrict(&self.backups_dir, 0o700)?;
        // The private key is the server identity: only its owner may read it.
        if self.key_file.exists() {
            restrict(&self.key_file, 0o600)?;
        }
        Ok(())
    }

    /// Directory holding every snapshot of `db`. One subdirectory per logical
    /// name (names cannot contain `/`, so a name is always one path component).
    #[cfg(feature = "backup")]
    pub fn backup_dir(&self, db: &str) -> anyhow::Result<PathBuf> {
        validate_db_name(db)?;
        Ok(self.backups_dir.join(db))
    }

    /// Map a logical db name to a filesystem path.
    /// `#users` is an alias for the users.db file itself.
    pub fn db_path(&self, name: &str) -> anyhow::Result<PathBuf> {
        validate_db_name(name)?;
        if name == "#users" {
            return Ok(self.users_db.clone());
        }
        Ok(self.dbs_dir.join(format!("{name}.db")))
    }

    /// Path of one snapshot file: `backups/<db>/<id>.db`.
    #[cfg(feature = "backup")]
    pub fn backup_path(&self, db: &str, id: &str) -> anyhow::Result<PathBuf> {
        validate_backup_id(id)?;
        Ok(self.backup_dir(db)?.join(format!("{id}.db")))
    }

    #[allow(dead_code)]
    pub fn is_users_alias(name: &str) -> bool {
        name == "#users"
    }
}

/// Set `path` to `mode` (unix only; a no-op elsewhere). Failing to tighten
/// permissions is an error, not a warning: a world-readable `users.db` is a
/// secret leak, so startup must not continue past it.
pub fn restrict(path: &std::path::Path, mode: u32) -> anyhow::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
            .map_err(|e| anyhow::anyhow!("chmod {mode:o} {}: {e}", path.display()))?;
    }
    #[cfg(not(unix))]
    let _ = (path, mode);
    Ok(())
}

/// Validate a backup id (the only part of a snapshot path a client controls).
/// Rules: non-empty, max 64 chars, `[0-9A-Za-z_-]` only — so an id can never
/// escape the per-database backups directory.
#[cfg(feature = "backup")]
pub fn validate_backup_id(id: &str) -> anyhow::Result<()> {
    if id.is_empty() {
        anyhow::bail!("empty backup id");
    }
    if id.len() > 64 {
        anyhow::bail!("backup id too long (max 64)");
    }
    if !id
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        anyhow::bail!("invalid backup id '{id}'");
    }
    Ok(())
}

/// Validate a logical database name.
///
/// Rules:
/// - non-empty, max 64 chars
/// - no `/`, `\`, NUL bytes, no `..` sequences
/// - first char: alphanumeric, `#`, `~`, `_`
/// - rest: alphanumeric, `_`, `-`, `.`, `#`, `~`
pub fn validate_db_name(name: &str) -> anyhow::Result<()> {
    if name.is_empty() {
        anyhow::bail!("empty database name");
    }
    if name.len() > 64 {
        anyhow::bail!("database name too long (max 64)");
    }
    if name.contains('/') || name.contains('\\') || name.contains('\0') {
        anyhow::bail!("invalid database name: path separators not allowed");
    }
    if name.contains("..") {
        anyhow::bail!("invalid database name: '..' not allowed");
    }
    let mut chars = name.chars();
    let first = chars.next().unwrap();
    if !(first.is_alphanumeric() || first == '#' || first == '~' || first == '_') {
        anyhow::bail!("invalid database name: bad first character '{first}'");
    }
    for c in chars {
        if !(c.is_alphanumeric() || c == '_' || c == '-' || c == '.' || c == '#' || c == '~') {
            anyhow::bail!("invalid database name: bad character '{c}'");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_names() {
        for n in ["shop", "#secrets", "~public", "#users", "my-db_1", "a.b"] {
            assert!(validate_db_name(n).is_ok(), "{n}");
        }
    }

    #[test]
    fn invalid_names() {
        for n in [
            "",
            "../evil",
            "a/b",
            "a\\b",
            "..",
            "foo;bar",
            "foo bar",
            ".hidden",
            "/abs",
        ] {
            assert!(validate_db_name(n).is_err(), "{n}");
        }
    }

    #[test]
    fn users_alias_maps_to_users_db() {
        let p = TinyPaths::from_root(PathBuf::from("/tmp/x"));
        assert_eq!(p.db_path("#users").unwrap(), PathBuf::from("/tmp/x/users.db"));
        assert_eq!(
            p.db_path("shop").unwrap(),
            PathBuf::from("/tmp/x/dbs/shop.db")
        );
        // `#`/`~` prefixes are kept literally in the filename
        assert_eq!(
            p.db_path("#s").unwrap(),
            PathBuf::from("/tmp/x/dbs/#s.db")
        );
    }

    #[test]
    fn resolve_honours_the_root_env_var_and_falls_back_to_home() {
        let root = std::env::temp_dir().join(format!(
            "tinydb-resolve-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        // SAFETY: nothing else in this binary reads TINYDB_ROOT.
        unsafe { std::env::set_var("TINYDB_ROOT", &root) };
        assert_eq!(TinyPaths::resolve().unwrap().root, root);
        unsafe { std::env::remove_var("TINYDB_ROOT") };
        // No override: the home directory's `.tinydb` is the root.
        assert!(TinyPaths::resolve().unwrap().root.ends_with(".tinydb"));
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
}
