use anyhow::Result;
use std::io::{BufRead, IsTerminal, Write};

use crate::commands::hook_run::toplevel;
use crate::core::hook_manager::HookManager;
use crate::core::logger::Logger;
use crate::core::trust::{self, GitDirs, HOOKS_DIR_NAME};

/// Show what changed in .mobhook/ since it was last trusted, then record the
/// current tree as trusted for this worktree.
pub fn run(yes: bool) -> Result<()> {
    let logger = Logger::new(false);
    logger.header("mobhook trust");

    let root = toplevel()?;
    let dirs = GitDirs::locate(&root)?;
    if !root.join(HOOKS_DIR_NAME).is_dir() {
        anyhow::bail!(".mobhook/ not found. Run \"mobhook init\" first.");
    }
    let tree = trust::scan(&root)?;
    if !tree.untrusted.is_empty() {
        anyhow::bail!(trust::untrusted_message(&tree.untrusted));
    }

    let path = dirs.manifest_path();
    let old = trust::load(&path)?;
    let diff = trust::diff(&old.clone().unwrap_or_default(), &tree.entries);
    if old.is_some() && diff.is_empty() {
        logger.success("Nothing to trust: .mobhook/ matches the trusted manifest.");
        return Ok(());
    }

    logger.info("Changes since .mobhook/ was last trusted:");
    for line in diff.lines() {
        logger.info(&line);
    }
    logger.info("These files run as git hooks on this machine. Review them before trusting");
    logger.info("(e.g. `git diff` or `git log -p -- .mobhook/`).");
    logger.line();

    if !yes {
        if !std::io::stdin().is_terminal() {
            anyhow::bail!("Not a terminal: re-run with --yes to trust these changes");
        }
        print!("Trust these files? [y/N] ");
        std::io::stdout().flush()?;
        let mut answer = String::new();
        std::io::stdin().lock().read_line(&mut answer)?;
        if !matches!(answer.trim(), "y" | "Y" | "yes" | "YES") {
            anyhow::bail!("Not trusted; hooks will keep refusing to run until you trust .mobhook/");
        }
    }

    trust::save(&path, &tree.entries)?;
    logger.success(&format!(
        "Trusted {} file(s) in .mobhook/ for this worktree",
        tree.entries.len()
    ));

    if !HookManager::new(&root).uses_dispatchers()? {
        logger.warn(
            "core.hooksPath does not point at mobhook's dispatchers yet: run \"mobhook update\" so hooks are verified before they run.",
        );
    }
    Ok(())
}
