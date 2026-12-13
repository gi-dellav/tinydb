//! One server per data root.
//!
//! Two servers on the same `<root>` would corrupt each other: SQLite's own
//! locking does not cover `db_drop`/`db_restore`, which `rename` a new file
//! over one another process still has open (stale WAL replay, split-brain
//! reads). An exclusive `flock` on `<root>/.lock` makes "one server per root"
//! a hard invariant. The kernel drops the lock when the process exits, so a
//! crash never leaves a stale lock behind.

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::Path;

/// Held for the life of the process; dropping it releases the lock.
#[derive(Debug)]
pub struct RootLock {
    _file: File,
}

impl RootLock {
    /// Take the root lock or fail because another instance holds it.
    pub fn acquire(root: &Path) -> anyhow::Result<Self> {
        let path = root.join(".lock");
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)
            .map_err(|e| anyhow::anyhow!("open {}: {e}", path.display()))?;
        try_exclusive(&file).map_err(|e| match e {
            LockError::Held(e) => anyhow::anyhow!(
                "{}: another tinydb server is already serving {} ({e}); \
                 stop it first, or point TINYDB_ROOT elsewhere",
                path.display(),
                root.display()
            ),
            LockError::Io(e) => anyhow::anyhow!("flock {}: {e}", path.display()),
        })?;
        let _ = crate::paths::restrict(&path, 0o600);
        // Diagnostic only: which process holds the lock.
        let _ = file.set_len(0);
        let _ = (&file).write_all(format!("{}\n", std::process::id()).as_bytes());
        Ok(Self { _file: file })
    }
}

/// Why taking the lock failed.
enum LockError {
    /// Another process holds it.
    Held(std::io::Error),
    Io(std::io::Error),
}

/// Exclusive non-blocking lock, via `std` (`flock` on unix, `LockFileEx` on
/// windows) — no hand-declared FFI, no `unsafe`.
fn try_exclusive(file: &File) -> Result<(), LockError> {
    match file.try_lock() {
        Ok(()) => Ok(()),
        Err(std::fs::TryLockError::WouldBlock) => {
            Err(LockError::Held(std::io::ErrorKind::WouldBlock.into()))
        }
        // A platform without advisory locks cannot enforce the invariant, but
        // refusing to start there would be worse: the operator keeps the
        // single-instance contract instead.
        Err(std::fs::TryLockError::Error(e)) if e.kind() == std::io::ErrorKind::Unsupported => {
            eprintln!("warning: filesystem locks are unsupported here; run one server per root");
            Ok(())
        }
        Err(std::fs::TryLockError::Error(e)) => Err(LockError::Io(e)),
    }
}
