use anyhow::{Context, Result};
use std::ffi::OsString;
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{self, Command};
use std::time::{Duration, SystemTime};

use crate::core::trust::{self, GitDirs, HOOKS_DIR_NAME};
use crate::core::validate::is_supported_hook_type;

/// Private run copies older than this are left over from killed hooks.
const STALE_RUN_DIR: Duration = Duration::from_secs(24 * 60 * 60);

/// Entry point of the dispatchers. `.mobhook/` is copied into a private
/// directory while being hashed; the copy runs only if its digest is one the
/// user trusted, so a branch switch mid-run cannot swap in unverified steps.
pub fn run(hook_type: &str, args: Vec<OsString>) -> Result<()> {
    if std::env::var("MOBHOOK").as_deref() == Ok("0") {
        eprintln!("mobhook: MOBHOOK=0, skipping {hook_type} hook");
        process::exit(0);
    }
    if !is_supported_hook_type(hook_type) {
        anyhow::bail!("Unsupported hook type {hook_type:?}");
    }
    match run_verified(hook_type, args) {
        Ok(code) => process::exit(code),
        // Advisory hooks never fail git because of mobhook itself (e.g. an
        // oversized file in a branch would otherwise abort every ref update).
        Err(e) if trust::is_advisory_hook(hook_type) => {
            eprintln!("mobhook: skipped the {hook_type} hook (nothing was run): {e:#}");
            process::exit(trust::skipped_exit_code(hook_type));
        }
        Err(e) => Err(e),
    }
}

/// Returns the exit code to use.
fn run_verified(hook_type: &str, args: Vec<OsString>) -> Result<i32> {
    // No work tree (bare repository): there is no .mobhook/ to run.
    let Ok(root) = toplevel() else {
        return Ok(0);
    };
    // No .mobhook/ at all (e.g. a branch from before mobhook): nothing to run.
    if fs::symlink_metadata(root.join(HOOKS_DIR_NAME)).is_err() {
        return Ok(0);
    }

    let dirs = GitDirs::locate(&root)?;
    let store = dirs.store();
    store.import_legacy()?;
    let run_root = dirs.state_dir().join("run");
    fs::create_dir_all(&run_root)?;
    let private = tempfile::Builder::new()
        .prefix("hook-")
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(&run_root)
        .context("Failed to create a private run directory")?;
    prune_stale_run_dirs(&run_root, private.path());
    let tree = trust::snapshot(&root, private.path())?;

    if !tree.untrusted.is_empty() {
        drop(private);
        return Ok(skip(
            hook_type,
            &trust::untrusted_message(&tree.untrusted),
            Vec::new(),
        ));
    }
    let rel = format!("{HOOKS_DIR_NAME}/{hook_type}");
    if !store.has_tree(&tree.entries) {
        // Also when .mobhook/<hook_type> was deleted: the rest of the tree
        // is not a trusted state, so a gate must not open silently.
        drop(private);
        let base = store.last_tree()?.unwrap_or_default();
        let lines = trust::diff(&base, &tree.entries).lines();
        return Ok(skip(
            hook_type,
            &format!("{HOOKS_DIR_NAME}/ does not match any state you have trusted:"),
            lines,
        ));
    }
    if !tree.entries.contains_key(&rel) {
        // A trusted state without this hook: nothing to run.
        return Ok(0);
    }

    let status = Command::new(private.path().join(&rel))
        .args(args)
        // Steps can tell they run inside a hook; `mobhook trust` refuses there.
        .env("MOBHOOK_IN_HOOK", "1")
        .status();
    drop(private);
    let status = status.with_context(|| format!("Failed to run {rel}"))?;
    Ok(status
        .code()
        .unwrap_or_else(|| 128 + status.signal().unwrap_or(1)))
}

/// Remove run copies left behind by killed hooks: directories named
/// `hook-*`, owned by the current user, older than STALE_RUN_DIR.
fn prune_stale_run_dirs(run_root: &Path, current: &Path) {
    let Ok(me) = fs::metadata(current).map(|m| m.uid()) else {
        return;
    };
    let Ok(entries) = fs::read_dir(run_root) else {
        return;
    };
    let now = SystemTime::now();
    for entry in entries.flatten() {
        let path = entry.path();
        if path == current || !entry.file_name().to_string_lossy().starts_with("hook-") {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        let old = meta
            .modified()
            .ok()
            .and_then(|m| now.duration_since(m).ok())
            .is_some_and(|age| age > STALE_RUN_DIR);
        if meta.is_dir() && meta.uid() == me && old {
            fs::remove_dir_all(&path).ok();
        }
    }
}

/// Report an untrusted tree and return the exit code: gating hooks fail,
/// advisory hooks (post-*, reference-transaction, ...) only warn.
fn skip(hook_type: &str, reason: &str, details: Vec<String>) -> i32 {
    let code = trust::skipped_exit_code(hook_type);
    if trust::is_advisory_hook(hook_type) {
        eprintln!("mobhook: skipped the {hook_type} hook (nothing was run): {reason}");
    } else {
        eprintln!("mobhook: refusing to run the {hook_type} hook: {reason}");
    }
    for line in details {
        eprintln!("{line}");
    }
    eprintln!(
        "mobhook: review the changes and trust them with \"mobhook trust\" (it shows the full diff)."
    );
    if !trust::is_advisory_hook(hook_type) {
        match trust::bypass_hint(hook_type) {
            Some(hint) => eprintln!("mobhook: to skip hooks once: {hint}, or MOBHOOK=0."),
            None => eprintln!("mobhook: to skip hooks once: MOBHOOK=0."),
        }
    }
    code
}

/// Top-level directory of the current worktree.
pub fn toplevel() -> Result<PathBuf> {
    let cwd = std::env::current_dir()?;
    trust::rev_parse_path(&cwd, "--show-toplevel").context("Not inside a git work tree")
}
