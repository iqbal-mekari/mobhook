use anyhow::Result;
use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process;

use crate::core::config::MobhookConfig;
use crate::core::hook_manager::{is_mobhook_hooks_path, HookManager};
use crate::core::logger::Logger;
use crate::core::preset::{config_state, reviewed_marker, ConfigState};
use crate::core::remote_sync::RemoteSync;
use crate::core::review;
use crate::core::tools::{self, ToolLocation};
use crate::core::trust::{self, dispatcher_bin, dispatcher_script, is_dispatcher, GitDirs};
use crate::presets;

/// Report problems (read-only); exits 1 when any issue is found.
pub fn run() -> Result<()> {
    let logger = Logger::new(false);
    logger.header("mobhook doctor");

    let project_root = std::env::current_dir()?;
    let mut issues = 0;
    let mut issue = |logger: &Logger, msg: &str| {
        logger.warn(msg);
        issues += 1;
    };

    // Configuration
    logger.info("Configuration:");
    let config_path = project_root.join("mobhook.yaml");
    let config = if config_path.exists() {
        match MobhookConfig::load(&config_path) {
            Ok(config) => {
                logger.success("mobhook.yaml is valid");
                if config.remote.is_some() {
                    logger.success("Remote sync configured");
                } else {
                    logger.info("No remote configured (optional)");
                }
                let hook_count: usize = config.hooks.values().map(|h| h.order.len()).sum();
                logger.info(&format!("{hook_count} hook step(s) configured"));
                Some(config)
            }
            Err(e) => {
                issue(&logger, &format!("mobhook.yaml has errors: {e:#}"));
                None
            }
        }
    } else {
        issue(
            &logger,
            "mobhook.yaml not found -- run \"mobhook init\" first",
        );
        None
    };
    logger.line();

    // .mobhook/
    logger.info("Hooks directory:");
    let hooks_dir = project_root.join(".mobhook");
    let hooks_ok = fs::symlink_metadata(&hooks_dir)
        .map(|m| m.is_dir())
        .unwrap_or(false);
    if hooks_ok {
        logger.success(".mobhook/ exists");
    } else {
        issue(
            &logger,
            ".mobhook/ not found (or not a directory) -- run \"mobhook init\" first",
        );
    }
    if let (Some(config), true) = (&config, hooks_ok) {
        for (hook_type, hook) in &config.hooks {
            for entry in &hook.order {
                let script = hooks_dir.join(&entry.name).join("script.sh");
                let ok = fs::symlink_metadata(&script)
                    .map(|m| m.file_type().is_file() && m.permissions().mode() & 0o100 != 0)
                    .unwrap_or(false);
                if !ok {
                    issue(
                        &logger,
                        &format!(
                            "Step '{}' under '{hook_type}': .mobhook/{}/script.sh is missing or not executable",
                            entry.name, entry.name
                        ),
                    );
                }
            }
        }
        check_presets(&logger, config, &hooks_dir, &mut issue);
    }
    logger.line();

    // Git setup, dispatchers and trust
    logger.info("Git hooks and trust:");
    let mgr = HookManager::new(&project_root);
    match GitDirs::locate(&project_root) {
        Err(e) => issue(&logger, &format!("{e:#}")),
        Ok(dirs) => {
            // With an untrusted mobhook.yaml, `update` cannot install or
            // remove dispatchers: trusting is the fix.
            let config_trusted = trust::read_config(&project_root)
                .ok()
                .flatten()
                .is_some_and(|c| dirs.store().has_config(&c));
            let fix = if config_trusted {
                "run \"mobhook update\""
            } else {
                "review the changes and run \"mobhook trust\""
            };
            let hooks = dirs.hooks_dir();
            let hooks_canon = hooks.canonicalize().unwrap_or(hooks.clone());
            match mgr.local_hooks_path() {
                Ok(Some(v)) if matches!(v.as_str(), ".mobhook" | "./.mobhook" | ".mobhook/") => issue(
                    &logger,
                    &format!("core.hooksPath = .mobhook (legacy setup: hooks from any checked-out branch run unverified) -- {fix} to migrate"),
                ),
                Ok(Some(v)) if is_mobhook_hooks_path(&v) && Path::new(&v) != hooks_canon => issue(
                    &logger,
                    &format!("core.hooksPath = {v} is an outdated or stale mobhook setting -- {fix}"),
                ),
                Ok(_) => {}
                Err(e) => issue(&logger, &format!("{e:#}")),
            }
            match mgr.effective_hooks_dir() {
                Ok(eff) if eff == hooks_canon => {
                    logger.success(&format!("git runs hooks from {}", hooks.display()))
                }
                Ok(eff) => issue(
                    &logger,
                    &format!(
                        "git runs hooks from {} instead of {} (core.hooksPath) -- {fix}",
                        eff.display(),
                        hooks.display()
                    ),
                ),
                Err(e) => issue(&logger, &format!("{e:#}")),
            }

            if let Some(config) = &config {
                check_dispatchers(&logger, config, &hooks, &dirs.repo_roots(), fix, &mut issue);
            }

            let store = dirs.store();
            match trust::scan(&project_root) {
                Ok(tree) if !tree.untrusted.is_empty() => {
                    issue(&logger, &trust::untrusted_message(&tree.untrusted))
                }
                Ok(tree) if store.has_tree(&tree.entries) => logger.success(".mobhook/ is trusted"),
                Ok(tree) => {
                    issue(
                        &logger,
                        ".mobhook/ does not match any trusted state (hooks will refuse to run):",
                    );
                    let base = store.last_tree().ok().flatten().unwrap_or_default();
                    for line in trust::diff(&base, &tree.entries).lines() {
                        logger.warn(&line);
                    }
                    logger.warn("Review the changes, then run \"mobhook trust\".");
                }
                Err(e) => issue(&logger, &format!("{e:#}")),
            }
            match trust::read_config(&project_root) {
                Ok(Some(c)) if !store.has_config(&c) => issue(
                    &logger,
                    "mobhook.yaml is not trusted: \"mobhook update\" will not trust what it generates -- run \"mobhook trust\"",
                ),
                Ok(_) => {}
                Err(e) => issue(&logger, &format!("{e:#}")),
            }
        }
    }
    logger.line();

    // Tools the configured presets need on PATH
    logger.info("Tools required by the configured presets:");
    let used: BTreeSet<String> = config
        .as_ref()
        .map(|c| c.installed_presets().into_iter().collect())
        .unwrap_or_default();
    for (name, preset, hint) in tools::PRESET_TOOLS {
        let needed = used.contains(*preset);
        let report = |logger: &Logger, msg: String, issue: &mut dyn FnMut(&Logger, &str)| {
            if needed {
                issue(logger, &msg);
            } else {
                logger.info(&format!(
                    "{msg} (not needed: {preset} preset not configured)"
                ));
            }
        };
        match tools::locate_tool(name) {
            ToolLocation::OnPath(p) => logger.success(&format!("{name}: {} (on PATH)", p.display())),
            ToolLocation::ExtraDir(p) => logger.success(&format!(
                "{name}: {} (not on PATH; the security hook adds this directory)",
                p.display()
            )),
            ToolLocation::LegacyBinOnly(p) => report(
                &logger,
                format!(
                    "{name}: only at {} (not on PATH, so the hook cannot use it) -- install: {hint}",
                    p.display()
                ),
                &mut issue,
            ),
            ToolLocation::Missing => report(
                &logger,
                format!("{name}: not found on PATH -- install: {hint}"),
                &mut issue,
            ),
        }
    }
    logger.line();

    if issues == 0 {
        logger.success("All checks passed!");
        Ok(())
    } else {
        logger.error(&format!("{issues} issue(s) found"));
        process::exit(1);
    }
}

fn check_dispatchers(
    logger: &Logger,
    config: &MobhookConfig,
    hooks: &Path,
    repo_roots: &[PathBuf],
    fix: &str,
    issue: &mut impl FnMut(&Logger, &str),
) {
    for (hook_type, hook) in &config.hooks {
        if hook.order.is_empty() {
            continue;
        }
        let path = hooks.join(hook_type);
        let content = fs::read(&path).unwrap_or_default();
        if !is_dispatcher(&content) {
            issue(
                logger,
                &format!(".git/hooks/{hook_type}: mobhook dispatcher missing -- {fix}"),
            );
            continue;
        }
        let text = String::from_utf8_lossy(&content);
        let bin = dispatcher_bin(&text).unwrap_or_default();
        let bin_path = (!bin.is_empty()).then(|| PathBuf::from(&bin));
        let intact = text == dispatcher_script(hook_type, bin_path.as_deref())
            && fs::metadata(&path)
                .map(|m| m.permissions().mode() & 0o100 != 0)
                .unwrap_or(false);
        if !intact {
            issue(
                logger,
                &format!(".git/hooks/{hook_type}: dispatcher was modified -- {fix}"),
            );
        } else if bin_path
            .as_deref()
            .is_some_and(|p| trust::is_inside(p, repo_roots))
        {
            issue(
                logger,
                &format!(
                    ".git/hooks/{hook_type}: points at a mobhook binary inside this repository ({}), which a branch could replace -- install mobhook elsewhere and run \"mobhook update\"",
                    review::sanitize(&bin)
                ),
            );
        } else if !bin_path.as_deref().is_some_and(|p| {
            fs::metadata(p).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
        }) {
            issue(
                logger,
                &format!(
                    ".git/hooks/{hook_type}: points at a missing mobhook binary ({}) -- {fix}",
                    review::sanitize(&bin)
                ),
            );
        }
    }
}

/// Built-in preset scripts must match their source (bundle, or the verified
/// remote cache). Preset config files: an older bundled default is replaced
/// by update; a customised file must be reviewed against the current default.
fn check_presets(
    logger: &Logger,
    config: &MobhookConfig,
    hooks_dir: &Path,
    issue: &mut impl FnMut(&Logger, &str),
) {
    let remote: Option<Option<HashMap<String, PathBuf>>> = config
        .remote
        .as_ref()
        .map(|r| RemoteSync::new(logger).cached_files(r).ok().flatten());

    for preset in presets::builtin_presets() {
        let name = preset.name();
        let dir = hooks_dir.join(name);
        let Ok(dir_meta) = fs::symlink_metadata(&dir) else {
            continue;
        };
        if !dir_meta.is_dir() {
            issue(
                logger,
                &format!(".mobhook/{name} is not a directory: preset scripts cannot be restored"),
            );
            continue;
        }
        for file in preset.files() {
            let rel = &file.relative_path;
            let path = dir.join(rel);
            let shown = format!(".mobhook/{name}/{rel}");
            if let Ok(m) = fs::symlink_metadata(&path) {
                if !m.file_type().is_file() {
                    issue(
                        logger,
                        &format!("{shown} is not a regular file: it cannot be restored by \"mobhook update\" -- remove it"),
                    );
                    continue;
                }
            }
            let current = fs::read(&path).ok();
            if rel.ends_with(".sh") {
                let expected: Option<Vec<u8>> = match &remote {
                    None => Some(file.content.to_vec()),
                    Some(Some(files)) => match files.get(&format!("{name}/{rel}")) {
                        Some(p) => fs::read(p).ok(),
                        None => Some(file.content.to_vec()),
                    },
                    Some(None) => None,
                };
                match (expected, current) {
                    (None, _) => logger.info(&format!(
                        "{shown}: not verified (remote rules not cached -- run \"mobhook fetch {name}\")"
                    )),
                    (Some(_), None) => issue(
                        logger,
                        &format!("{shown} is missing -- run \"mobhook update\" to restore it"),
                    ),
                    (Some(e), Some(c)) if e != c => issue(
                        logger,
                        &format!("{shown} differs from its source -- run \"mobhook update\" to restore it"),
                    ),
                    _ => {}
                }
            } else if let Some(c) = current {
                match config_state(name, rel, file.content, &c) {
                    ConfigState::Current => {}
                    ConfigState::OldBundled => issue(
                        logger,
                        &format!("{shown} is an outdated bundled default -- run \"mobhook update\" to replace it"),
                    ),
                    ConfigState::Reviewed => logger.info(&format!(
                        "Note: {shown} is customised and marked as reviewed against this version's default"
                    )),
                    ConfigState::Customised => issue(
                        logger,
                        &format!(
                            "{shown} is customised and has not been reviewed against the current default. See the differences with \"mobhook diff-preset {name}\"; once reviewed, make its first line: {}",
                            reviewed_marker()
                        ),
                    ),
                }
            }
        }
    }
}
