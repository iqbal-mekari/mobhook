use anyhow::{Context, Result};
use std::ffi::OsString;
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{self, Command};

use crate::core::trust::{self, GitDirs, HOOKS_DIR_NAME};
use crate::core::validate::is_supported_hook_type;

/// Entry point of the dispatchers: verify .mobhook/ against the trusted
/// manifest, then exec `.mobhook/<hook_type>` with git's arguments and stdin.
/// Every failure exits non-zero (fail closed).
pub fn run(hook_type: &str, args: Vec<OsString>) -> Result<()> {
    if std::env::var("MOBHOOK").as_deref() == Ok("0") {
        eprintln!("mobhook: MOBHOOK=0, skipping {hook_type} hook");
        process::exit(0);
    }
    if !is_supported_hook_type(hook_type) {
        anyhow::bail!("Unsupported hook type {hook_type:?}");
    }

    let root = toplevel()?;
    let dirs = GitDirs::locate(&root)?;
    let tree = trust::scan(&root)?;
    let mut manifest = trust::load(&dirs.manifest_path())?;

    // A new linked worktree has no manifest of its own yet. If its .mobhook/
    // is byte-for-byte what the user already trusted in the main worktree,
    // adopt that manifest; any difference still fails closed.
    if manifest.is_none() && dirs.git_dir != dirs.common_dir && tree.untrusted.is_empty() {
        let main_manifest = dirs.common_dir.join("mobhook").join("trusted.manifest");
        if let Some(main) = trust::load(&main_manifest)? {
            if trust::diff(&main, &tree.entries).is_empty() {
                trust::save(&dirs.manifest_path(), &main)?;
                manifest = Some(main);
            }
        }
    }

    if !tree.untrusted.is_empty() {
        refuse(
            hook_type,
            &trust::untrusted_message(&tree.untrusted),
            Vec::new(),
        );
    }
    let Some(manifest) = manifest else {
        refuse(
            hook_type,
            "no trusted manifest exists for this worktree.",
            tree.entries
                .keys()
                .map(|p| format!("  untrusted: {p}"))
                .collect(),
        );
    };
    let diff = trust::diff(&manifest, &tree.entries);
    if !diff.is_empty() {
        refuse(
            hook_type,
            &format!("{HOOKS_DIR_NAME}/ differs from what you trusted:"),
            diff.lines(),
        );
    }

    let hook = root.join(HOOKS_DIR_NAME).join(hook_type);
    if !tree
        .entries
        .contains_key(&format!("{HOOKS_DIR_NAME}/{hook_type}"))
    {
        // Trusted tree has no such hook: nothing to run.
        process::exit(0);
    }
    let err = Command::new(&hook).args(args).exec();
    Err(err).with_context(|| format!("Failed to run {}", hook.display()))
}

fn refuse(hook_type: &str, reason: &str, details: Vec<String>) -> ! {
    eprintln!("mobhook: refusing to run the {hook_type} hook: {reason}");
    for line in details {
        eprintln!("{line}");
    }
    eprintln!(
        "mobhook: review these paths (e.g. `git diff` or `git log -p -- {HOOKS_DIR_NAME}/`), then run \"mobhook trust\"."
    );
    eprintln!("mobhook: to skip hooks for one command use --no-verify or MOBHOOK=0.");
    process::exit(1);
}

/// Top-level directory of the current worktree.
pub fn toplevel() -> Result<PathBuf> {
    let out = Command::new("git")
        .args(["rev-parse", "--show-toplevel"])
        .output()
        .context("Failed to run git rev-parse")?;
    if !out.status.success() {
        anyhow::bail!(
            "Not inside a git work tree: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    let path = String::from_utf8(out.stdout).context("Work tree path is not valid UTF-8")?;
    Ok(PathBuf::from(path.trim_end_matches('\n')))
}
