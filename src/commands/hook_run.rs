use anyhow::{Context, Result};
use std::ffi::OsString;
use std::fs;
use std::os::unix::process::ExitStatusExt;
use std::path::PathBuf;
use std::process::{self, Command};

use crate::core::trust::{self, GitDirs, HOOKS_DIR_NAME};
use crate::core::validate::is_supported_hook_type;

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

    let root = toplevel()?;
    // Nothing configured for this hook in the checked-out tree: nothing to run.
    if fs::symlink_metadata(root.join(HOOKS_DIR_NAME).join(hook_type)).is_err() {
        process::exit(0);
    }

    let dirs = GitDirs::locate(&root)?;
    let store = dirs.store();
    store.import_legacy()?;
    let run_root = dirs.state_dir().join("run");
    fs::create_dir_all(&run_root)?;
    let private = tempfile::Builder::new()
        .prefix("hook-")
        .tempdir_in(&run_root)
        .context("Failed to create a private run directory")?;
    let tree = trust::snapshot(&root, private.path())?;

    if !tree.untrusted.is_empty() {
        drop(private);
        skip(
            hook_type,
            &trust::untrusted_message(&tree.untrusted),
            Vec::new(),
        );
    }
    if !store.has_tree(&tree.entries) {
        drop(private);
        let base = store.last_tree()?.unwrap_or_default();
        let lines = trust::diff(&base, &tree.entries).lines();
        skip(
            hook_type,
            &format!("{HOOKS_DIR_NAME}/ does not match any state you have trusted:"),
            lines,
        );
    }
    let rel = format!("{HOOKS_DIR_NAME}/{hook_type}");
    if !tree.entries.contains_key(&rel) {
        drop(private);
        process::exit(0);
    }

    // process::exit skips destructors: remove the private copy explicitly.
    let status = Command::new(private.path().join(&rel)).args(args).status();
    drop(private);
    let status = status.with_context(|| format!("Failed to run {rel}"))?;
    let code = status
        .code()
        .unwrap_or_else(|| 128 + status.signal().unwrap_or(1));
    process::exit(code);
}

/// Report an untrusted tree and exit: gating hooks fail, advisory hooks
/// (post-*, reference-transaction, ...) only warn so git is never wedged.
fn skip(hook_type: &str, reason: &str, details: Vec<String>) -> ! {
    let code = trust::skipped_exit_code(hook_type);
    if trust::is_advisory_hook(hook_type) {
        eprintln!("mobhook: skipped the {hook_type} hook (nothing was run): {reason}");
    } else {
        eprintln!("mobhook: refusing to run the {hook_type} hook: {reason}");
    }
    for line in details {
        eprintln!("{line}");
    }
    eprintln!("mobhook: review the changes and trust them with \"mobhook trust\" (it shows the full diff).");
    if !trust::is_advisory_hook(hook_type) {
        match trust::bypass_hint(hook_type) {
            Some(hint) => eprintln!("mobhook: to skip hooks once: {hint}, or MOBHOOK=0."),
            None => eprintln!("mobhook: to skip hooks once: MOBHOOK=0."),
        }
    }
    process::exit(code);
}

/// Top-level directory of the current worktree.
pub fn toplevel() -> Result<PathBuf> {
    let cwd = std::env::current_dir()?;
    trust::rev_parse_path(&cwd, "--show-toplevel").context("Not inside a git work tree")
}
