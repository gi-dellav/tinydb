//! Automatic snapshots: the clock behind [`crate::backup::BackupStore`].
//!
//! `[backup] every_s = N` makes the server snapshot every database on its own,
//! so durability never depends on someone remembering `backup create`. The loop
//! wakes every [`TICK`] and snapshots any database whose newest snapshot is
//! older than `every_s`: a restart, a skipped window or a hand-taken snapshot
//! all land in the same "is it due?" test instead of a fixed grid.
//!
//! The loop runs in-process on purpose: the root lock already guarantees one
//! server per data root, so no external scheduler can double-run it and no
//! second copy has to learn where the files live.
//!
//! Off-site copies stay the operator's command (`upload_cmd`): no object-store
//! SDK and no credentials inside the server. `{dir}` is substituted and the
//! command runs as the server account after every round that took a snapshot.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;

use crate::backup::now_ms;
use crate::config::BackupConfig;
use crate::dbadmin::DbAdmin;
use crate::paths::TinyPaths;

/// How often the scheduler looks for due databases. Short against any sane
/// `every_s`, so a due window is never missed by more than one minute.
const TICK: Duration = Duration::from_secs(60);

/// Placeholder in `upload_cmd` that expands to the backups directory.
const DIR_PLACEHOLDER: &str = "{dir}";

/// Spawn the scheduler, or `None` when it is off (`every_s = 0` or backups
/// disabled). The returned handle may be dropped: the task lives until the
/// process exits.
pub fn spawn(
    admin: Arc<DbAdmin>,
    paths: Arc<TinyPaths>,
    config: Arc<BackupConfig>,
) -> Option<tokio::task::JoinHandle<()>> {
    let every_ms = interval_ms(&config)?;
    Some(tokio::spawn(async move {
        loop {
            let (admin, paths, config) = (admin.clone(), paths.clone(), config.clone());
            // Copying a database is a blocking SQLite + fsync job, and the
            // upload command is a child process: both belong off the executor.
            let round =
                tokio::task::spawn_blocking(move || run_once(&admin, &paths, &config, every_ms))
                    .await;
            match round {
                Ok(0) => {}
                Ok(taken) => eprintln!("  scheduled backups: {taken} snapshot(s) taken"),
                Err(e) => eprintln!("  scheduled backups: task failed: {e}"),
            }
            tokio::time::sleep(TICK).await;
        }
    }))
}

/// Milliseconds between snapshots, or `None` when automatic snapshots are off
/// (`enabled = false`, which also makes the `db_backup*` ops refuse).
pub fn interval_ms(config: &BackupConfig) -> Option<u64> {
    if !config.enabled {
        return None;
    }
    match config.every_s {
        0 => None,
        seconds => Some(seconds.saturating_mul(1000)),
    }
}

/// True when a database whose newest snapshot is `newest_ms` needs one now.
/// A clock that jumped backwards looks like "not due yet" rather than a storm
/// of snapshots every tick.
pub fn is_due(newest_ms: Option<u64>, now_ms: u64, every_ms: u64) -> bool {
    match newest_ms {
        None => true,
        Some(ms) => now_ms.saturating_sub(ms) >= every_ms,
    }
}

/// `template` with `{dir}` replaced by the backups directory, quoted when the
/// shell would otherwise reinterpret it (a root with a space or a `;`).
pub fn upload_command(template: &str, dir: &Path) -> String {
    template.replace(DIR_PLACEHOLDER, &shell_quote(&dir.display().to_string()))
}

/// Leave a plain path alone (the common case stays readable in the log) and
/// single-quote anything a shell could act on.
fn shell_quote(s: &str) -> String {
    let plain = !s.is_empty()
        && s.chars().all(|c| {
            c.is_ascii_alphanumeric()
                || matches!(c, '/' | '.' | '-' | '_' | ':' | '+' | ',' | '=' | '@')
        });
    if plain {
        return s.to_string();
    }
    #[cfg(not(windows))]
    {
        format!("'{}'", s.replace('\'', r"'\''"))
    }
    #[cfg(windows)]
    {
        format!("\"{}\"", s.replace('"', "\"\""))
    }
}

/// One pass: snapshot everything that is due, then run the upload command.
/// Returns how many snapshots were taken. Blocking.
pub fn run_once(admin: &DbAdmin, paths: &TinyPaths, config: &BackupConfig, every_ms: u64) -> usize {
    let now = now_ms();
    let mut taken = 0;
    for db in admin.list().unwrap_or_default() {
        // Newest by timestamp, not by list order: a clock change or a
        // hand-copied snapshot must not look like a fresh backup.
        let newest = admin
            .backups_of(Some(&db))
            .ok()
            .and_then(|list| list.iter().map(|b| b.created_ms).max());
        if !is_due(newest, now, every_ms) {
            continue;
        }
        match admin.backup(&db) {
            Ok(_) => taken += 1,
            Err(e) => eprintln!("  scheduled backup of '{db}' failed: {e:#}"),
        }
    }
    if taken > 0
        && let Some(template) = config.upload_cmd.as_deref()
        && let Err(e) = upload(template, &paths.backups_dir)
    {
        eprintln!("  backup upload failed: {e:#}");
    }
    taken
}

/// Run `template` with `{dir}` substituted. Output is inherited, so the
/// command's failures reach the server log.
fn upload(template: &str, dir: &Path) -> anyhow::Result<()> {
    let command = upload_command(template, dir);
    let mut cmd = shell(&command);
    let status = cmd
        .status()
        .with_context(|| format!("run upload command '{command}'"))?;
    if !status.success() {
        anyhow::bail!("upload command '{command}' exited with {status}");
    }
    Ok(())
}

#[cfg(unix)]
fn shell(command: &str) -> std::process::Command {
    let mut cmd = std::process::Command::new("sh");
    cmd.arg("-c").arg(command);
    cmd
}

#[cfg(not(unix))]
fn shell(command: &str) -> std::process::Command {
    let mut cmd = std::process::Command::new("cmd");
    cmd.arg("/C").arg(command);
    cmd
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn every(seconds: u64) -> BackupConfig {
        BackupConfig {
            every_s: seconds,
            ..BackupConfig::default()
        }
    }

    #[test]
    fn zero_seconds_means_manual_only() {
        assert!(interval_ms(&every(0)).is_none());
        assert_eq!(interval_ms(&every(3_600)), Some(3_600_000));
        // No overflow panic on an absurd value.
        assert_eq!(interval_ms(&every(u64::MAX)), Some(u64::MAX));
    }

    #[test]
    fn disabled_backups_never_schedule_a_round() {
        // `enabled = false` makes every snapshot op refuse, so a scheduled
        // round would only log a failure per database per minute.
        let off = BackupConfig {
            enabled: false,
            ..every(3_600)
        };
        assert!(interval_ms(&off).is_none());
    }

    #[test]
    fn a_database_is_due_only_once_its_window_passed() {
        // Never snapshotted: due immediately.
        assert!(is_due(None, 1_000, 60_000));
        // Fresh: not due.
        assert!(!is_due(Some(1_000), 60_999, 60_000));
        // Exactly one interval old: due.
        assert!(is_due(Some(1_000), 61_000, 60_000));
        // Long overdue (the server was down): due, not "skipped".
        assert!(is_due(Some(1_000), 10_000_000, 60_000));
    }

    #[test]
    fn a_clock_that_went_backwards_waits_instead_of_storming() {
        assert!(!is_due(Some(5_000), 1_000, 60_000));
    }

    #[test]
    fn upload_command_substitutes_the_backups_dir() {
        let dir = PathBuf::from("/srv/tinydb/backups");
        assert_eq!(
            upload_command("rclone sync {dir} b2:shop/tinydb", &dir),
            "rclone sync /srv/tinydb/backups b2:shop/tinydb"
        );
        // No placeholder: the command is passed through untouched.
        assert_eq!(upload_command("true", &dir), "true");
    }

    #[cfg(unix)]
    #[test]
    fn a_directory_the_shell_could_read_into_is_quoted() {
        let plain = PathBuf::from("/srv/tinydb/backups");
        assert_eq!(
            shell_quote(&plain.display().to_string()),
            "/srv/tinydb/backups"
        );
        // A space, or anything else `sh -c` would act on, gets quoted.
        assert_eq!(
            upload_command("rclone sync {dir} b2:acme", Path::new("/srv/my tinydb")),
            "rclone sync '/srv/my tinydb' b2:acme"
        );
        assert_eq!(shell_quote("/srv/x;rm -rf /"), "'/srv/x;rm -rf /'");
        assert_eq!(shell_quote("/srv/it's"), r"'/srv/it'\''s'");
        assert_eq!(shell_quote(""), "''", "an empty path is still one argument");
    }

    #[cfg(unix)]
    #[test]
    fn a_failing_upload_command_is_reported() {
        let err = upload("exit 3", Path::new("/tmp")).unwrap_err();
        assert!(err.to_string().contains("exited with"), "{err}");
        assert!(upload("true", Path::new("/tmp")).is_ok());
    }
}
