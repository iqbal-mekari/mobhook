use anyhow::Result;
use std::fs;
use std::io::{BufRead, IsTerminal, Write};

use crate::commands::hook_run::toplevel;
use crate::core::config::MobhookConfig;
use crate::core::hook_manager::HookManager;
use crate::core::logger::Logger;
use crate::core::review;
use crate::core::trust::{self, GitDirs, CONFIG_FILE, HOOKS_DIR_NAME};

/// Maximum diff lines printed in total before the rest is summarised.
const MAX_TOTAL_LINES: usize = 2000;

/// Show the content of every change since the last trusted state, then add
/// the current `.mobhook/` tree and `mobhook.yaml` to the trusted set.
pub fn run(yes: bool) -> Result<()> {
    let logger = Logger::new(false);
    logger.header("mobhook trust");
    if std::env::var_os("MOBHOOK_IN_HOOK").is_some() {
        anyhow::bail!(
            "Refusing to trust from inside a running hook: run \"mobhook trust\" yourself"
        );
    }

    let root = toplevel()?;
    let dirs = GitDirs::locate(&root)?;
    let store = dirs.store();
    store.import_legacy()?;
    super::repair_quietly(&root, &logger);

    if !root.join(HOOKS_DIR_NAME).is_dir() {
        anyhow::bail!(".mobhook/ not found. Run \"mobhook init\" first.");
    }
    let tree = trust::scan(&root)?;
    if !tree.untrusted.is_empty() {
        anyhow::bail!(trust::untrusted_message(&tree.untrusted));
    }
    let config = trust::read_config(&root)?;
    let tree_ok = store.has_tree(&tree.entries);
    let config_ok = config.as_ref().is_none_or(|c| store.has_config(c));

    if tree_ok && config_ok {
        store.add_tree(&root, &tree.entries)?;
        if let Some(c) = &config {
            store.add_config(c)?;
        }
        activate_trusted(&root, &logger)?;
        logger.success("Nothing to trust: .mobhook/ and mobhook.yaml are already trusted.");
        return Ok(());
    }

    let base = store.last_tree()?.unwrap_or_default();
    if base.is_empty() {
        logger.info("Nothing was trusted in this worktree before: showing every file.");
    } else {
        logger.info("Changes since the state you last trusted:");
    }
    logger.line();

    let mut shown = 0usize;
    let mut print_block = |title: String, lines: Vec<String>| {
        println!("{title}");
        for l in lines {
            if shown >= MAX_TOTAL_LINES {
                println!("    ... (output truncated; inspect the files directly)");
                return;
            }
            println!("    {l}");
            shown += 1;
        }
        println!();
    };

    let mut reviewed_paths = Vec::new();
    if !config_ok {
        let old = store.last_config();
        let lines = review::content_diff(
            old.as_deref(),
            config.as_deref(),
            review::MAX_LINES_PER_FILE,
        )?;
        print_block(format!("=== {CONFIG_FILE} (changed)"), lines);
        reviewed_paths.push(CONFIG_FILE.to_string());
    }

    let diff = trust::diff(&base, &tree.entries);
    for (kind, paths) in [
        ("added", &diff.added),
        ("changed", &diff.changed),
        ("removed", &diff.removed),
    ] {
        for path in paths {
            reviewed_paths.push(path.clone());
            let old_entry = base.get(path);
            let new_entry = tree.entries.get(path);
            let old = old_entry.and_then(|e| store.blob(&e.sha256));
            let new = if new_entry.is_some() {
                Some(fs::read(root.join(path))?)
            } else {
                None
            };
            let mut lines = Vec::new();
            if let (Some(o), Some(n)) = (old_entry, new_entry) {
                if o.exec != n.exec {
                    lines.push(format!(
                        "mode: {} -> {}",
                        if o.exec {
                            "executable"
                        } else {
                            "not executable"
                        },
                        if n.exec {
                            "executable"
                        } else {
                            "not executable"
                        }
                    ));
                }
            }
            if old_entry.is_some() && old.is_none() {
                lines.push(
                    "(previously trusted content was not stored; showing the current file)".into(),
                );
                lines.extend(review::content_diff(
                    None,
                    new.as_deref(),
                    review::MAX_LINES_PER_FILE,
                )?);
            } else {
                lines.extend(review::content_diff(
                    old.as_deref(),
                    new.as_deref(),
                    review::MAX_LINES_PER_FILE,
                )?);
            }
            print_block(format!("=== {} ({kind})", review::sanitize(path)), lines);
        }
    }

    let attrs = review::attribute_warnings(&root, &reviewed_paths);
    if !attrs.is_empty() {
        logger.warn("git attributes apply to these paths; they can hide or alter changes in `git diff` (the diff above ignores them):");
        for a in attrs {
            logger.warn(&a);
        }
        logger.line();
    }

    logger.info("These files run as git hooks on this machine.");
    if !yes {
        if !std::io::stdin().is_terminal() {
            anyhow::bail!("Not a terminal: re-run with --yes to trust these changes");
        }
        print!("Trust them? [y/N] ");
        std::io::stdout().flush()?;
        let mut answer = String::new();
        std::io::stdin().lock().read_line(&mut answer)?;
        if !matches!(answer.trim(), "y" | "Y" | "yes" | "YES") {
            anyhow::bail!("Not trusted; hooks will keep refusing to run this content");
        }
    }

    // Re-scan: trust exactly what is on disk now (add_tree re-checks hashes).
    let now = trust::scan(&root)?;
    if now.entries != tree.entries || trust::read_config(&root)? != config {
        anyhow::bail!(".mobhook/ or mobhook.yaml changed while you were reviewing; run \"mobhook trust\" again");
    }
    store.add_tree(&root, &tree.entries)?;
    if let Some(c) = &config {
        store.add_config(c)?;
    }
    logger.success(&format!(
        "Trusted {} file(s) in .mobhook/{}",
        tree.entries.len(),
        if config.is_some() {
            " and mobhook.yaml"
        } else {
            ""
        }
    ));
    activate_trusted(&root, &logger)?;
    Ok(())
}

/// mobhook.yaml is trusted now: install/remove dispatchers to match it.
fn activate_trusted(root: &std::path::Path, logger: &Logger) -> Result<()> {
    let path = root.join(CONFIG_FILE);
    if !path.exists() {
        return Ok(());
    }
    let config = MobhookConfig::load(&path)?;
    HookManager::with_logger(root, logger).activate(&config)
}
