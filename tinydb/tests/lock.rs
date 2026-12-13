//! Tests moved out of `tinydb::lock`.

use std::path::PathBuf;

use tinydb::lock::RootLock;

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
    let text = std::fs::read_to_string(root.join(".lock.pid")).unwrap();
    assert_eq!(text.trim(), std::process::id().to_string());
    let _ = std::fs::remove_dir_all(&root);
}
