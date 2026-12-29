use std::path::PathBuf;

use anyhow::Context;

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
    /// `<root>/auth.key`: the server secret that makes a fake login salt
    /// unpredictable, so the challenge cannot be used to list accounts.
    pub auth_key: PathBuf,
    /// `<root>/backups/<db>/<id>.db` — only when the `backup` feature is on.
    #[cfg(feature = "backup")]
    pub backups_dir: PathBuf,
}

impl TinyPaths {
    pub fn resolve() -> anyhow::Result<Self> {
        Self::resolve_from(std::env::var("TINYDB_ROOT").ok(), dirs::home_dir())
    }

    /// `resolve` with its two environment inputs passed in, so the precedence
    /// rule is testable without mutating the process environment.
    pub fn resolve_from(root_env: Option<String>, home: Option<PathBuf>) -> anyhow::Result<Self> {
        if let Some(root) = root_env {
            return Ok(Self::from_root(PathBuf::from(root)));
        }
        let home = home.ok_or_else(|| anyhow::anyhow!("cannot resolve home dir"))?;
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
            auth_key: root.join("auth.key"),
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
        if self.auth_key.exists() {
            restrict(&self.auth_key, 0o600)?;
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

/// Read a file that holds a secret (a private key, the per-install auth key),
/// tightening its mode to `0o600` first.
///
/// The mode is looked at on the open handle the bytes come from, not on the
/// path, so a file swapped in between cannot be read with a mode nobody saw.
/// Tightening rather than refusing matches `ensure_dirs`, which already locks
/// these files down at boot: an owner-only file is what is being read either
/// way, and a failure to close the window stops the read.
pub fn read_secret(path: &std::path::Path) -> anyhow::Result<Vec<u8>> {
    let file = std::fs::File::open(path).with_context(|| format!("open {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = file
            .metadata()
            .with_context(|| format!("stat {}", path.display()))?
            .permissions()
            .mode()
            & 0o777;
        if mode & 0o077 != 0 {
            restrict(path, 0o600)?;
        }
    }
    let mut bytes = Vec::new();
    std::io::Read::read_to_end(&mut &file, &mut bytes)
        .with_context(|| format!("read {}", path.display()))?;
    Ok(bytes)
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
