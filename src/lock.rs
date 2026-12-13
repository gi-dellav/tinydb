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
        sync::try_exclusive(&file).map_err(|e| {
            anyhow::anyhow!(
                "{}: another tinydb server is already serving {} ({e}); \
                 stop it first, or point TINYDB_ROOT elsewhere",
                path.display(),
                root.display()
            )
        })?;
        let _ = crate::paths::restrict(&path, 0o600);
        // Diagnostic only: which process holds the lock.
        let _ = file.set_len(0);
        let _ = (&file).write_all(format!("{}\n", std::process::id()).as_bytes());
        Ok(Self { _file: file })
    }
}

#[cfg(unix)]
mod sync {
    use std::fs::File;
    use std::io;
    use std::os::fd::AsRawFd;

    const LOCK_EX: i32 = 2;
    const LOCK_NB: i32 = 4;

    // `flock` ships with libc, which the process already links: declaring the
    // one symbol avoids a `libc` dependency.
    unsafe extern "C" {
        fn flock(fd: i32, operation: i32) -> i32;
    }

    /// Exclusive non-blocking lock. `WouldBlock` means another process holds it.
    pub fn try_exclusive(file: &File) -> io::Result<()> {
        // SAFETY: the fd belongs to `file` and is valid for this call.
        let rc = unsafe { flock(file.as_raw_fd(), LOCK_EX | LOCK_NB) };
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }
}

#[cfg(not(unix))]
mod sync {
    use std::fs::File;
    use std::io;

    /// Not enforced off unix: run a single instance per root.
    pub fn try_exclusive(_file: &File) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn temp_root(tag: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!(
            "tinydb-lock-{}-{tag}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        root
    }

    #[cfg(unix)]
    #[test]
    fn second_instance_is_refused_and_crash_releases() {
        let root = temp_root("second");
        let first = RootLock::acquire(&root).unwrap();
        let err = RootLock::acquire(&root).unwrap_err().to_string();
        assert!(err.contains("another tinydb server"), "{err}");
        // Releasing (what process exit does) makes the root usable again.
        drop(first);
        let _again = RootLock::acquire(&root).unwrap();
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_root_that_does_not_exist_cannot_be_locked() {
        let root = temp_root("missing").join("absent");
        let err = RootLock::acquire(&root).unwrap_err().to_string();
        assert!(err.contains("open"), "{err}");
    }

    #[test]
    fn lock_file_holds_the_pid() {
        let root = temp_root("pid");
        let _lock = RootLock::acquire(&root).unwrap();
        let text = std::fs::read_to_string(root.join(".lock")).unwrap();
        assert_eq!(text.trim(), std::process::id().to_string());
        let _ = std::fs::remove_dir_all(&root);
    }
}
