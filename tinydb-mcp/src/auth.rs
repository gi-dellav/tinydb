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
//! than silently accepted.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use anyhow::Context;
use serde::Deserialize;
use tinydb_client_lib::store::Store;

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
pub struct Entry {
    /// The secret itself. Never printed: see [`Tokens`]'s `Debug`.
    token: String,
    pub profile: String,
    pub identity: Identity,
}

/// Token -> saved server -> identity, resolved once at startup so a bad token
/// file fails before the server ever accepts a connection.
pub struct Tokens {
    entries: Vec<Entry>,
}

impl std::fmt::Debug for Tokens {
    /// The entries hold the tokens themselves: count them, never print them.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Tokens")
            .field("entries", &self.entries.len())
            .finish()
    }
}

impl Tokens {
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        require_private(path)?;
        let text =
            std::fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
        let file: File =
            serde_json::from_str(&text).with_context(|| format!("parse {}", path.display()))?;
        if file.tokens.is_empty() {
            anyhow::bail!("{} lists no tokens", path.display());
        }
        let store = Store::open();
        let mut entries = Vec::with_capacity(file.tokens.len());
        for (token, profile) in file.tokens {
            if token.trim().is_empty() {
                anyhow::bail!("{} has an empty token", path.display());
            }
            let identity = identity_from_profile(&store, &profile).with_context(|| {
                format!("token for saved server '{profile}' in {}", path.display())
            })?;
            entries.push(Entry {
                token,
                profile,
                identity,
            });
        }
        Ok(Self { entries })
    }

    /// The entry behind `token`, or `None`.
    ///
    /// Every entry is compared in full and in constant time, so neither timing
    /// nor an early exit says how close a probe was to a real token.
    pub fn entry(&self, token: &str) -> Option<&Entry> {
        let token = token.trim();
        let mut hit = None;
        for entry in &self.entries {
            if ct_eq(entry.token.as_bytes(), token.as_bytes()) {
                hit = Some(entry);
            }
        }
        hit
    }

    pub fn resolve(&self, token: &str) -> Option<Identity> {
        self.entry(token).map(|e| e.identity.clone())
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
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

/// Equal-length-independent, branch-free-on-content comparison.
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    let mut diff = a.len() as u64 ^ b.len() as u64;
    for i in 0..a.len().max(b.len()) {
        let x = a.get(i).copied().unwrap_or(0);
        let y = b.get(i).copied().unwrap_or(0);
        diff |= u64::from(x ^ y);
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::ct_eq;

    #[test]
    fn constant_time_compare_agrees_with_equality() {
        assert!(ct_eq(b"", b""));
        assert!(ct_eq(b"abc", b"abc"));
        assert!(!ct_eq(b"abc", b"abd"));
        assert!(!ct_eq(b"abc", b"ab"));
        assert!(!ct_eq(b"", b"a"));
        assert!(!ct_eq(b"a", b""));
        // 256 bytes vs 0 must not wrap the length difference to zero.
        assert!(!ct_eq(&[0u8; 256], b""));
        assert!(!ct_eq(&[0u8; 256], &[0u8; 255]));
    }
}
