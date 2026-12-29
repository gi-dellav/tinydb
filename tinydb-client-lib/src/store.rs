//! Per-server client profiles: host/port, username, password, pinned cert.
//!
//! Secrets live in the OS keyring (Secret Service / Keychain / Credential
//! Manager). On hosts where the keyring is unavailable (headless servers
//! without a Secret Service daemon) they fall back to a `0600` TOML file at
//! `~/.tinydb/client.toml`. Force either backend with
//! `TINYDB_CLIENT_STORE=keyring|file`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::Context;
use serde::{Deserialize, Serialize};

/// Keyring service name (all our entries share it).
const SERVICE: &str = "tinydb-cli";
/// Entry holding the name of the default server.
const DEFAULT_KEY: &str = "@default";
/// Entry holding the JSON array of known server names (keyring cannot list).
const INDEX_KEY: &str = "@servers";
/// Probe entry used to detect a usable keyring.
const PROBE_KEY: &str = "@probe";

pub const DEFAULT_PORT: u16 = 4777;

/// One saved server. The password is a secret; everything else is public.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Profile {
    pub host: String,
    #[serde(default = "default_port")]
    pub port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    /// PEM of the certificate pinned for this server. Pinning by fingerprint
    /// (like SSH `known_hosts`) is what lets a self-signed server be trusted
    /// from any machine without a CA.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_pem: Option<String>,
}

fn default_port() -> u16 {
    DEFAULT_PORT
}

impl std::fmt::Debug for Profile {
    /// Redacted on purpose: a `Profile` inside a `{:?}` is how a password ends
    /// up in a log line or a bug report.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Profile")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("user", &self.user)
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .field("cert_pem", &self.cert_pem.as_ref().map(|_| "<pinned cert>"))
            .finish()
    }
}

/// On-disk shape of the fallback store.
#[derive(Debug, Default, Serialize, Deserialize)]
struct FileStore {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    default: Option<String>,
    #[serde(default)]
    servers: BTreeMap<String, Profile>,
}

enum Backend {
    Keyring,
    File(PathBuf),
}

pub struct Store {
    backend: Backend,
}

impl Store {
    /// Keyring unless `TINYDB_CLIENT_STORE=file` (or the keyring does not
    /// answer), in which case the TOML fallback is used.
    pub fn open() -> Self {
        let forced = std::env::var("TINYDB_CLIENT_STORE").ok();
        let backend = match forced.as_deref() {
            Some("keyring") => {
                if let Err(e) = probe_keyring() {
                    eprintln!("note: keyring requested but unusable: {e:#}");
                }
                Backend::Keyring
            }
            Some("file") | Some("toml") => Backend::File(config_path()),
            _ => match probe_keyring() {
                Ok(()) => Backend::Keyring,
                Err(e) => {
                    eprintln!(
                        "note: OS keyring unavailable ({e:#}); storing credentials in {} (0600)",
                        config_path().display()
                    );
                    Backend::File(config_path())
                }
            },
        };
        Self { backend }
    }

    /// Explicit file backend (tests, and `TINYDB_CLIENT_STORE=file`).
    #[cfg(test)]
    pub fn file_at(path: impl Into<PathBuf>) -> Self {
        Self {
            backend: Backend::File(path.into()),
        }
    }

    pub fn backend_name(&self) -> String {
        match &self.backend {
            Backend::Keyring => "keyring".to_string(),
            Backend::File(p) => p.display().to_string(),
        }
    }

    pub fn get(&self, name: &str) -> anyhow::Result<Option<Profile>> {
        match &self.backend {
            Backend::Keyring => match entry(name)?.get_password() {
                Ok(json) => {
                    Ok(Some(serde_json::from_str(&json).with_context(|| {
                        format!("saved profile '{name}' is corrupt")
                    })?))
                }
                Err(keyring::Error::NoEntry) => Ok(None),
                Err(e) => {
                    Err(anyhow::Error::new(e).context(format!("read keyring entry '{name}'")))
                }
            },
            Backend::File(path) => Ok(read_file(path)?.servers.get(name).cloned()),
        }
    }

    pub fn put(&self, name: &str, profile: &Profile) -> anyhow::Result<()> {
        match &self.backend {
            Backend::Keyring => {
                let json = serde_json::to_string(profile)?;
                entry(name)?.set_password(&json).map_err(|e| {
                    anyhow::Error::new(e).context(format!("store keyring entry '{name}'"))
                })?;
                let mut names = self.names()?;
                if !names.iter().any(|n| n == name) {
                    names.push(name.to_string());
                    names.sort();
                    self.write_index(&names)?;
                }
                Ok(())
            }
            Backend::File(path) => {
                let mut file = read_file(path)?;
                file.servers.insert(name.to_string(), profile.clone());
                write_file(path, &file)
            }
        }
    }

    pub fn remove(&self, name: &str) -> anyhow::Result<()> {
        match &self.backend {
            Backend::Keyring => {
                match entry(name)?.delete_credential() {
                    Ok(()) | Err(keyring::Error::NoEntry) => {}
                    Err(e) => {
                        return Err(
                            anyhow::Error::new(e).context(format!("delete keyring entry '{name}'"))
                        );
                    }
                }
                let names: Vec<String> = self.names()?.into_iter().filter(|n| n != name).collect();
                self.write_index(&names)?;
                if self.default_server()?.as_deref() == Some(name) {
                    self.set_default(None)?;
                }
                Ok(())
            }
            Backend::File(path) => {
                let mut file = read_file(path)?;
                file.servers.remove(name);
                if file.default.as_deref() == Some(name) {
                    file.default = None;
                }
                write_file(path, &file)
            }
        }
    }

    pub fn names(&self) -> anyhow::Result<Vec<String>> {
        match &self.backend {
            Backend::Keyring => match entry(INDEX_KEY)?.get_password() {
                // An unreadable index is an error, never an empty list: `put`
                // rewrites the index from what this returns, so swallowing it
                // would silently drop every other saved server from
                // `server list` while their keyring entries stayed behind.
                Ok(json) => serde_json::from_str(&json).context("saved server index is corrupt"),
                Err(keyring::Error::NoEntry) => Ok(Vec::new()),
                Err(e) => Err(anyhow::Error::new(e).context("read keyring index")),
            },
            Backend::File(path) => Ok(read_file(path)?.servers.keys().cloned().collect()),
        }
    }

    pub fn default_server(&self) -> anyhow::Result<Option<String>> {
        match &self.backend {
            Backend::Keyring => match entry(DEFAULT_KEY)?.get_password() {
                Ok(name) => Ok(Some(name)),
                Err(keyring::Error::NoEntry) => Ok(None),
                Err(e) => Err(anyhow::Error::new(e).context("read keyring default")),
            },
            Backend::File(path) => Ok(read_file(path)?.default),
        }
    }

    pub fn set_default(&self, name: Option<&str>) -> anyhow::Result<()> {
        match &self.backend {
            Backend::Keyring => {
                let e = entry(DEFAULT_KEY)?;
                match name {
                    Some(n) => e
                        .set_password(n)
                        .map_err(|e| anyhow::Error::new(e).context("store keyring default"))?,
                    None => match e.delete_credential() {
                        Ok(()) | Err(keyring::Error::NoEntry) => {}
                        Err(e) => {
                            return Err(anyhow::Error::new(e).context("clear keyring default"));
                        }
                    },
                }
                Ok(())
            }
            Backend::File(path) => {
                let mut file = read_file(path)?;
                file.default = name.map(|n| n.to_string());
                write_file(path, &file)
            }
        }
    }

    fn write_index(&self, names: &[String]) -> anyhow::Result<()> {
        entry(INDEX_KEY)?
            .set_password(&serde_json::to_string(names)?)
            .map_err(|e| anyhow::Error::new(e).context("store keyring index"))
    }
}

fn entry(name: &str) -> anyhow::Result<keyring::Entry> {
    keyring::Entry::new(SERVICE, name).map_err(|e| anyhow::Error::new(e).context("open keyring"))
}

fn probe_keyring() -> anyhow::Result<()> {
    let e = entry(PROBE_KEY)?;
    e.set_password("1")
        .map_err(|e| anyhow::Error::new(e).context("keyring probe"))?;
    let _ = e.delete_credential();
    Ok(())
}

/// `~/.tinydb/client.toml` (honours `TINYDB_ROOT`, like the server does).
pub fn config_path() -> PathBuf {
    if let Ok(root) = std::env::var("TINYDB_ROOT") {
        return PathBuf::from(root).join("client.toml");
    }
    let home = dirs::home_dir().unwrap_or_else(|| PathBuf::from("."));
    home.join(".tinydb").join("client.toml")
}

/// Read the credentials file, tightening its mode first: it holds passwords,
/// and the mode is looked at on the handle the bytes come from rather than on
/// the path, so a file swapped in between cannot be read with a mode nobody
/// saw. `write_file` does the same from its side.
fn read_file(path: &Path) -> anyhow::Result<FileStore> {
    match std::fs::File::open(path) {
        Ok(file) => {
            tighten(&file, path)?;
            let mut text = String::new();
            std::io::Read::read_to_string(&mut &file, &mut text)
                .with_context(|| format!("read {}", path.display()))?;
            toml::from_str(&text).with_context(|| format!("parse {}", path.display()))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(FileStore::default()),
        Err(e) => Err(anyhow::Error::new(e).context(format!("read {}", path.display()))),
    }
}

/// Force `0o600` on an open file whose mode is looser than that (Unix; a
/// no-op elsewhere, where the file's ACLs are the operator's business).
fn tighten(file: &std::fs::File, path: &Path) -> anyhow::Result<()> {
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
    #[cfg(not(unix))]
    let _ = (file, path);
    Ok(())
}

fn write_file(path: &Path, file: &FileStore) -> anyhow::Result<()> {
    if let Some(parent) = path.parent() {
        // A directory this call creates is ours to keep private, like the
        // server does for its root.
        let fresh = !parent.exists();
        std::fs::create_dir_all(parent)?;
        if fresh {
            restrict(parent, 0o700)?;
        }
    }
    // The file holds passwords, so it is created 0600 rather than chmod'ed
    // afterwards: that would leave a readable window on the way in.
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let text = toml::to_string_pretty(file)?;
    let mut out = opts
        .open(path)
        .with_context(|| format!("create {}", path.display()))?;
    std::io::Write::write_all(&mut out, text.as_bytes())
        .with_context(|| format!("write {}", path.display()))?;
    drop(out);
    // `mode` above only applies when the file is *created*: a `client.toml`
    // that already existed keeps whatever mode it had, passwords included.
    restrict(path, 0o600)?;
    Ok(())
}

/// Force a mode on something that holds credentials (Unix; a no-op elsewhere).
fn restrict(path: &Path, mode: u32) -> anyhow::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let current = std::fs::metadata(path)
            .map_err(|e| anyhow::Error::new(e).context(format!("stat {}", path.display())))?;
        if current.permissions().mode() & 0o777 != mode {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
                .with_context(|| format!("chmod {mode:o} {}", path.display()))?;
        }
    }
    #[cfg(not(unix))]
    let _ = (path, mode);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store(tag: &str) -> (Store, PathBuf) {
        let path = std::env::temp_dir().join(format!(
            "tinydb-store-{}-{tag}-{:?}.toml",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_file(&path);
        (Store::file_at(path.clone()), path)
    }

    fn profile() -> Profile {
        Profile {
            host: "db.lan".into(),
            port: 4777,
            user: Some("alice".into()),
            password: Some("s3cret".into()),
            cert_pem: Some("-----BEGIN CERTIFICATE-----\nxx\n-----END CERTIFICATE-----\n".into()),
        }
    }

    #[test]
    fn roundtrip() {
        let (s, path) = store("roundtrip");
        assert!(s.get("prod").unwrap().is_none());
        s.put("prod", &profile()).unwrap();
        assert_eq!(s.get("prod").unwrap(), Some(profile()));
        assert_eq!(s.names().unwrap(), vec!["prod".to_string()]);
        s.remove("prod").unwrap();
        assert!(s.get("prod").unwrap().is_none());
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn default_server_persists_and_clears_on_remove() {
        let (s, path) = store("default");
        s.put("prod", &profile()).unwrap();
        assert_eq!(s.default_server().unwrap(), None);
        s.set_default(Some("prod")).unwrap();
        assert_eq!(s.default_server().unwrap(), Some("prod".to_string()));
        s.remove("prod").unwrap();
        assert_eq!(s.default_server().unwrap(), None);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn missing_file_is_empty_store() {
        let (s, path) = store("missing");
        assert!(s.names().unwrap().is_empty());
        assert_eq!(s.default_server().unwrap(), None);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn file_is_private() {
        let (s, path) = store("perms");
        s.put("prod", &profile()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600, "credentials file must be 0600");
        }
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn an_existing_wide_open_file_is_tightened() {
        let (s, path) = store("tighten");
        // `mode` only applies on create, so a file left world-readable by an
        // older version (or a careless `cp`) would keep that mode forever.
        std::fs::write(&path, "").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        }
        s.put("prod", &profile()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600, "an existing file is tightened too");
        }
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn a_profile_never_prints_its_password() {
        let shown = format!("{:?}", profile());
        assert!(!shown.contains("s3cret"), "{shown}");
        assert!(shown.contains("<redacted>"), "{shown}");
        assert!(shown.contains("db.lan"), "{shown}");
    }
}
