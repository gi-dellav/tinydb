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
    /// The file's bytes as last read. Compared on every lookup: a `(mtime,
    /// length)` stamp can repeat — a rewrite inside the same timestamp tick, or
    /// one that keeps the length — and a revocation that is not noticed is a
    /// token that still works. The file is a few hundred bytes, so reading it
    /// is cheaper than the risk.
    seen: Mutex<Option<Vec<u8>>>,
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
        let bytes = std::fs::read(path).with_context(|| format!("read {}", path.display()))?;
        let entries = parse_entries(path, &bytes)?;
        Ok(Self {
            path: path.to_path_buf(),
            entries: RwLock::new(entries),
            seen: Mutex::new(Some(bytes)),
        })
    }

    /// Re-read the file if it changed. A file that is gone, unreadable, no
    /// longer private or no longer valid revokes every token: failing closed is
    /// the only safe answer to a token file we cannot trust.
    fn refresh(&self) {
        let now = std::fs::read(&self.path).ok();
        let mut seen = self.seen.lock().unwrap();
        if *seen == now {
            return;
        }
        let parsed = match &now {
            Some(bytes) => parse_entries(&self.path, bytes),
            None => Err(anyhow::anyhow!(
                "{} is gone or unreadable",
                self.path.display()
            )),
        };
        *seen = now;
        match parsed {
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

/// A token is a credential someone types into a client config by hand, so a
/// short one is a guessable one: this is the floor below which a token file is
/// refused rather than accepted as a very weak password.
pub const MIN_TOKEN_LEN: usize = 32;

/// Parse the file's bytes into entries. The mode gate runs first: the file is
/// a secret store, and a world-readable one is not trusted whatever it says.
fn parse_entries(path: &Path, bytes: &[u8]) -> anyhow::Result<Vec<Entry>> {
    require_private(path)?;
    let text = std::str::from_utf8(bytes).with_context(|| format!("read {}", path.display()))?;
    let file: File =
        serde_json::from_str(text).with_context(|| format!("parse {}", path.display()))?;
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
        if token.len() < MIN_TOKEN_LEN {
            anyhow::bail!(
                "{} has a token shorter than {MIN_TOKEN_LEN} characters: \
                 generate one with `openssl rand -hex 32`",
                path.display()
            );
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
    use super::*;

    #[test]
    fn a_short_token_is_refused() {
        let dir = std::env::temp_dir().join(format!("tinydb-mcp-short-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("tokens.json");
        std::fs::write(&path, r#"{"tokens": {"abcd": "prod"}}"#).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let err = format!(
            "{:#}",
            parse_entries(&path, &std::fs::read(&path).unwrap())
                .err()
                .expect("a short token is refused")
        );
        assert!(err.contains("shorter than"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
