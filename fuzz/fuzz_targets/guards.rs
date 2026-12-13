#![no_main]

//! The trust-boundary guards: the SQL single-statement filter and the two path
//! validators. A panic here is a remote crash; an accepted name that escapes
//! the data root is a path traversal.

use libfuzzer_sys::fuzz_target;
use tinydb::paths::{TinyPaths, validate_backup_id, validate_db_name};
use tinydb::db::single_statement;

fuzz_target!(|s: &str| {
    // 1. Single-statement filter: no panic, and idempotent (running it again on
    // its own output must accept, unchanged).
    if let Ok(sql) = single_statement(s) {
        let again = single_statement(&sql).expect("accepted SQL stays accepted");
        assert_eq!(again, sql);
        assert!(!sql.trim().is_empty());
    }

    // 2. Database names: an accepted name cannot escape the root.
    if validate_db_name(s).is_ok() {
        assert!(!s.contains('/') && !s.contains('\\') && !s.contains(".."));
        let paths = TinyPaths::from_root(std::path::PathBuf::from("/root"));
        let path = paths.db_path(s).expect("a valid name maps to a path");
        assert!(path.starts_with(&paths.root), "{path:?} escaped the root");
    }

    // 3. Backup ids (the only other client-chosen path component).
    if validate_backup_id(s).is_ok() {
        assert!(!s.is_empty() && !s.contains('/') && !s.contains(".."));
        let paths = TinyPaths::from_root(std::path::PathBuf::from("/root"));
        let path = paths
            .backup_path("shop", s)
            .expect("a valid id maps to a path");
        assert!(path.starts_with(&paths.backups_dir), "{path:?} escaped");
    }
});
