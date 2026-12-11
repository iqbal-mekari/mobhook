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
    let (root, resolved) = match locate_work_tree()? {
        WorkTree::Bare => return Ok(0),
        WorkTree::Found { root, via_fallback } => (root, via_fallback),
        WorkTree::Unresolved(why) => {
            if trust::is_advisory_hook(hook_type) {
                eprintln!("mobhook: skipped the {hook_type} hook (nothing was run): {why}");
                return Ok(trust::skipped_exit_code(hook_type));
            }
            eprintln!("mobhook: refusing to run the {hook_type} hook: {why}");
            eprintln!(
                "mobhook: run git from inside the work tree, or set MOBHOOK=0 to skip hooks."
            );
            return Ok(1);
        }
    };
    if resolved {
        // GIT_DIR/GIT_WORK_TREE set relative to git's cwd inside .git/ would be
        // wrong for every git call made from the work tree root below.
        // Single-threaded here, before any other thread exists.
        std::env::remove_var("GIT_DIR");
        std::env::remove_var("GIT_WORK_TREE");
    }
    // No .mobhook/ at all (e.g. a branch from before mobhook): nothing to run.
    if fs::symlink_metadata(root.join(HOOKS_DIR_NAME)).is_err() {
        if !trust::is_advisory_hook(hook_type) {
            eprintln!("mobhook: no .mobhook/ on this branch; {hook_type} hook not run");
        }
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

    let mut cmd = Command::new(private.path().join(&rel));
    cmd.args(args)
        // git runs hooks from the work tree root; do the same even when git
        // was started inside .git/.
        .current_dir(&root)
        // Steps can tell they run inside a hook; `mobhook trust` refuses there.
        .env("MOBHOOK_IN_HOOK", "1");
    if resolved {
        // A GIT_DIR relative to the original cwd would be wrong from the root.
        cmd.env_remove("GIT_DIR").env_remove("GIT_WORK_TREE");
    }
    let status = cmd.status();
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

enum WorkTree {
    /// A bare repository: there is no .mobhook/ to run.
    Bare,
    Found {
        root: PathBuf,
        via_fallback: bool,
    },
    Unresolved(String),
}

fn git_out(args: &[&str], cwd: Option<&Path>, clean_env: bool) -> Option<Vec<u8>> {
    let mut c = Command::new("git");
    if let Some(d) = cwd {
        c.current_dir(d);
    }
    if clean_env {
        c.env_remove("GIT_DIR").env_remove("GIT_WORK_TREE");
    }
    let out = c.args(args).output().ok()?;
    if !out.status.success() {
        return None;
    }
    let mut v = out.stdout;
    if v.last() == Some(&b'\n') {
        v.pop();
    }
    Some(v)
}

fn to_path(bytes: Vec<u8>, base: &Path) -> PathBuf {
    use std::os::unix::ffi::OsStringExt;
    let p = PathBuf::from(OsString::from_vec(bytes));
    if p.is_absolute() {
        p
    } else {
        base.join(p)
    }
}

/// Find the work tree whose .mobhook/ applies. Only a bare repository is a
/// quiet no-op: when git runs from inside `.git/` (no work tree discovered)
/// the work tree is derived from the git dir, so a gate cannot be bypassed
/// by `cd .git && git push`.
fn locate_work_tree() -> Result<WorkTree> {
    let cwd = std::env::current_dir()?;
    if let Some(top) = git_out(&["rev-parse", "--show-toplevel"], None, false) {
        return Ok(WorkTree::Found {
            root: to_path(top, &cwd),
            via_fallback: false,
        });
    }
    if git_out(&["rev-parse", "--is-bare-repository"], None, false).as_deref() == Some(b"true") {
        return Ok(WorkTree::Bare);
    }
    let Some(git_dir) = git_out(&["rev-parse", "--absolute-git-dir"], None, false) else {
        return Ok(WorkTree::Unresolved(
            "cannot determine the git directory".to_string(),
        ));
    };
    let git_dir = to_path(git_dir, &cwd);
    let mut candidates = Vec::new();
    // core.worktree (relative to the git dir).
    if let Some(wt) = git_out(&["config", "core.worktree"], None, false) {
        candidates.push(to_path(wt, &git_dir));
    }
    // Linked worktree: <common>/worktrees/<name>/gitdir names <wt>/.git.
    if let Ok(link) = fs::read_to_string(git_dir.join("gitdir")) {
        if let Some(parent) = Path::new(link.trim_end_matches('\n')).parent() {
            candidates.push(parent.to_path_buf());
        }
    }
    // Main worktree: <top>/.git.
    if git_dir.file_name().is_some_and(|n| n == ".git") {
        if let Some(parent) = git_dir.parent() {
            candidates.push(parent.to_path_buf());
        }
    }
    let want = git_dir.canonicalize().unwrap_or(git_dir.clone());
    for c in candidates {
        // Confirm the candidate really is a work tree of this git dir.
        let top = git_out(&["rev-parse", "--show-toplevel"], Some(&c), true);
        let gd = git_out(&["rev-parse", "--absolute-git-dir"], Some(&c), true);
        if let (Some(top), Some(gd)) = (top, gd) {
            let gd = to_path(gd, &c);
            if gd.canonicalize().unwrap_or(gd) == want {
                return Ok(WorkTree::Found {
                    root: to_path(top, &c),
                    via_fallback: true,
                });
            }
        }
    }
    Ok(WorkTree::Unresolved(format!(
        "cannot find the work tree for {}",
        git_dir.display()
    )))
}

/// Top-level directory of the current worktree.
pub fn toplevel() -> Result<PathBuf> {
    let cwd = std::env::current_dir()?;
    trust::rev_parse_path(&cwd, "--show-toplevel").context("Not inside a git work tree")
}
