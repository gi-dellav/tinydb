//! How a caller proves who it is.
//!
//! Two modes, both stateless on the MCP side:
//!
//! * [`Auth::Password`] — `Authorization: Bearer USER:PASSWORD`, forwarded to
//!   tinydb as-is. The MCP server holds no credential for anybody, but a
//!   password travels on every request, so it is only safe behind TLS.
//! * [`Auth::Token`] — `Authorization: Bearer <token>`, where the token names a
//!   server saved by `tinydb-cli server add`. The password never leaves the OS
//!   keyring (or the `0600` `client.toml`), never reaches a client config file,
//!   and can be revoked by removing one line from the token file.
//!
//! The token file is a secret store, so anything but `0600` is refused rather
//! than silently accepted. It is re-read whenever it changes on disk, so
//! deleting a line revokes that client without a restart.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::SystemTime;

use anyhow::Context;
use serde::Deserialize;
use tinydb_client_lib::store::Store;
use tinydb_proto_lib::scram::ct_eq;

use crate::session::Identity;

/// How callers identify themselves.
#[derive(Clone)]
pub enum Auth {
    /// Tinydb password in the `Authorization` header, forwarded per request.
    Password,
    /// Opaque per-client token mapped to a saved tinydb profile.
    Token(Arc<Tokens>),
}

impl std::fmt::Debug for Auth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Auth::Password => f.write_str("Auth::Password"),
            Auth::Token(t) => write!(f, "Auth::Token({} tokens)", t.len()),
        }
    }
}

/// The token file: `{"tokens": {"<token>": "<saved profile>"}}`.
///
/// JSON rather than TOML only because `serde_json` is already a dependency.
#[derive(Deserialize)]
struct File {
    #[serde(default)]
    tokens: BTreeMap<String, String>,
}

/// One token and the saved server it unlocks.
#[derive(Clone)]
pub struct Entry {
    /// The secret itself. Never printed: see [`Tokens`]'s `Debug`.
    token: String,
    pub profile: String,
    pub identity: Identity,
}

/// Token -> saved server -> identity, read at startup so a bad token file fails
/// before the server ever accepts a connection, and re-read when it changes.
pub struct Tokens {
    path: PathBuf,
    entries: RwLock<Vec<Entry>>,
    /// (mtime, length) of the file as last read. Anything else means the file
    /// was edited, truncated or removed: a revoke must not need a restart.
    seen: Mutex<Option<(Option<SystemTime>, u64)>>,
}

impl std::fmt::Debug for Tokens {
    /// The entries hold the tokens themselves: count them, never print them.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Tokens")
            .field("entries", &self.len())
            .finish()
    }
}

impl Tokens {
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let entries = read_entries(path)?;
        Ok(Self {
            path: path.to_path_buf(),
            entries: RwLock::new(entries),
            seen: Mutex::new(stamp(path)),
        })
    }

    /// Re-read the file if it changed. A file that is gone, unreadable, no
    /// longer private or no longer valid revokes every token: failing closed is
    /// the only safe answer to a token file we cannot trust.
    fn refresh(&self) {
        let now = stamp(&self.path);
        let mut seen = self.seen.lock().unwrap();
        if *seen == now {
            return;
        }
        *seen = now;
        match read_entries(&self.path) {
            Ok(entries) => {
                eprintln!(
                    "tinydb-mcp: reloaded {} ({} token(s))",
                    self.path.display(),
                    entries.len()
                );
                *self.entries.write().unwrap() = entries;
            }
            Err(e) => {
                eprintln!(
                    "tinydb-mcp: {e:#} — refusing every token until {} is fixed",
                    self.path.display()
                );
                self.entries.write().unwrap().clear();
            }
        }
    }

    /// The entry behind `token`, or `None`.
    ///
    /// Every entry is compared in full, so an early exit does not say how close
    /// a probe came to a real token.
    pub fn entry(&self, token: &str) -> Option<Entry> {
        self.refresh();
        let token = token.trim();
        let entries = self.entries.read().unwrap();
        let mut hit = None;
        for entry in entries.iter() {
            if ct_eq(entry.token.as_bytes(), token.as_bytes()) {
                hit = Some(entry.clone());
            }
        }
        hit
    }

    pub fn resolve(&self, token: &str) -> Option<Identity> {
        self.entry(token).map(|e| e.identity)
    }

    pub fn len(&self) -> usize {
        self.entries.read().unwrap().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// The file's identity as far as "was it changed?" is concerned. `None` means
/// it is not there (or cannot be stat'ed), which is itself a change.
fn stamp(path: &Path) -> Option<(Option<SystemTime>, u64)> {
    let meta = std::fs::metadata(path).ok()?;
    Some((meta.modified().ok(), meta.len()))
}

fn read_entries(path: &Path) -> anyhow::Result<Vec<Entry>> {
    require_private(path)?;
    let text = std::fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
    let file: File =
        serde_json::from_str(&text).with_context(|| format!("parse {}", path.display()))?;
    if file.tokens.is_empty() {
        anyhow::bail!("{} lists no tokens", path.display());
    }
    let store = Store::open();
    let mut entries = Vec::with_capacity(file.tokens.len());
    for (token, profile) in file.tokens {
        // A probe is trimmed before it is compared, so a token written with
        // stray spaces would otherwise be a credential nothing can present.
        let token = token.trim().to_string();
        if token.is_empty() {
            anyhow::bail!("{} has an empty token", path.display());
        }
        let identity = identity_from_profile(&store, &profile)
            .with_context(|| format!("token for saved server '{profile}' in {}", path.display()))?;
        entries.push(Entry {
            token,
            profile,
            identity,
        });
    }
    Ok(entries)
}

/// The saved profile is the only place a tinydb password lives.
fn identity_from_profile(store: &Store, profile: &str) -> anyhow::Result<Identity> {
    let saved = store.get(profile)?.ok_or_else(|| {
        anyhow::anyhow!(
            "unknown server '{profile}': save it with \
             `tinydb-cli server add {profile} --host HOST:PORT`"
        )
    })?;
    let user = saved
        .user
        .ok_or_else(|| anyhow::anyhow!("saved server '{profile}' has no username"))?;
    let password = saved
        .password
        .ok_or_else(|| anyhow::anyhow!("saved server '{profile}' has no password"))?;
    Ok(Identity { user, password })
}

/// A bearer token is a credential: refuse anything other users can read.
fn require_private(path: &Path) -> anyhow::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(path)
            .with_context(|| format!("stat {}", path.display()))?
            .permissions()
            .mode()
            & 0o777;
        if mode & 0o077 != 0 {
            anyhow::bail!(
                "{} is readable by other users (mode {mode:o}): run `chmod 600 {}`",
                path.display(),
                path.display()
            );
        }
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::stamp;
    use std::path::Path;

    #[test]
    fn a_missing_file_has_no_stamp() {
        assert!(stamp(Path::new("/nonexistent/tinydb/tokens.json")).is_none());
    }

    #[test]
    fn editing_a_file_changes_its_stamp() {
        let dir = std::env::temp_dir().join(format!("tinydb-mcp-stamp-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("tokens.json");
        std::fs::write(&path, "{}").unwrap();
        let before = stamp(&path);
        assert!(before.is_some());
        std::fs::write(&path, r#"{"tokens": {"a": "b"}}"#).unwrap();
        assert_ne!(stamp(&path), before, "a rewritten file is a new version");
        std::fs::remove_file(&path).unwrap();
        assert!(stamp(&path).is_none(), "a deleted file is a change too");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
