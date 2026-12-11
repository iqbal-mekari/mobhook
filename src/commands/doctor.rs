use anyhow::Result;
use std::collections::HashMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process;

use crate::core::config::MobhookConfig;
use crate::core::hook_manager::{is_mobhook_hooks_path, HookManager};
use crate::core::logger::Logger;
use crate::core::remote_sync::RemoteSync;
use crate::core::tools;
use crate::core::trust::{self, dispatcher_script, GitDirs};
use crate::presets;

/// Report problems; exits 1 when any issue is found so CI and scripts can rely on it.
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

    // Git configuration, dispatchers and trust
    logger.info("Git configuration and trust:");
    let mgr = HookManager::new(&project_root);
    match GitDirs::locate(&project_root) {
        Err(e) => issue(&logger, &format!("{e:#}")),
        Ok(dirs) => {
            let target = dirs.dispatcher_dir();
            match mgr.local_hooks_path() {
                Ok(Some(v)) if Path::new(&v) == target => {
                    logger.success("core.hooksPath points at mobhook's verified dispatchers")
                }
                Ok(Some(v)) if matches!(v.as_str(), ".mobhook" | "./.mobhook" | ".mobhook/") => issue(
                    &logger,
                    "core.hooksPath = .mobhook (legacy setup: hooks from any checked-out branch run unverified) -- run \"mobhook update\" to migrate",
                ),
                Ok(Some(v)) if is_mobhook_hooks_path(&v) => issue(
                    &logger,
                    &format!("core.hooksPath = {v} is a stale mobhook path -- run \"mobhook update\""),
                ),
                Ok(Some(v)) => issue(
                    &logger,
                    &format!("core.hooksPath = {v} (not managed by mobhook) -- run \"mobhook update\""),
                ),
                Ok(None) => issue(&logger, "core.hooksPath not set -- run \"mobhook init\""),
                Err(e) => issue(&logger, &format!("{e:#}")),
            }

            if let Some(config) = &config {
                for (hook_type, hook) in &config.hooks {
                    if hook.order.is_empty() {
                        continue;
                    }
                    let path = target.join(hook_type);
                    let ok = fs::read_to_string(&path)
                        .map(|c| c == dispatcher_script(hook_type))
                        .unwrap_or(false)
                        && fs::metadata(&path)
                            .map(|m| m.permissions().mode() & 0o100 != 0)
                            .unwrap_or(false);
                    if !ok {
                        issue(
                            &logger,
                            &format!("Dispatcher for {hook_type} is missing or modified -- run \"mobhook update\""),
                        );
                    }
                }
            }

            match (trust::scan(&project_root), trust::load(&dirs.manifest_path())) {
                (Ok(tree), _) if !tree.untrusted.is_empty() => {
                    issue(&logger, &trust::untrusted_message(&tree.untrusted))
                }
                (Ok(_), Ok(None)) => issue(
                    &logger,
                    "No trust manifest for this worktree -- review .mobhook/ and run \"mobhook trust\"",
                ),
                (Ok(tree), Ok(Some(m))) => {
                    let d = trust::diff(&m, &tree.entries);
                    if d.is_empty() {
                        logger.success(".mobhook/ matches the trusted manifest");
                    } else {
                        issue(
                            &logger,
                            ".mobhook/ differs from the trusted manifest (hooks will refuse to run):",
                        );
                        for line in d.lines() {
                            logger.warn(&line);
                        }
                        logger.warn("Review the paths, then run \"mobhook trust\".");
                    }
                }
                (Err(e), _) | (_, Err(e)) => issue(&logger, &format!("{e:#}")),
            }
        }
    }
    logger.line();

    // Tools (informational: a missing scanner is reported by the preset itself)
    logger.info("Tools used by the bundled presets:");
    for (name, hint) in tools::TOOL_HINTS {
        if tools::find_tool(name).is_some() {
            logger.success(&format!("{name}: available"));
        } else {
            logger.warn(&format!("{name}: not found -- {hint}"));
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

/// Built-in preset scripts must match their source (bundle, or the verified
/// remote cache); a script that cannot be restored is an issue. Preset config
/// files are project-owned: a difference from the bundled default is a note.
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
        if fs::symlink_metadata(&dir).is_err() {
            continue;
        }
        if !fs::symlink_metadata(&dir)
            .map(|m| m.is_dir())
            .unwrap_or(false)
        {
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
            let meta = fs::symlink_metadata(&path);
            if let Ok(m) = &meta {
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
            } else if current.as_deref().is_some_and(|c| c != file.content) {
                logger.info(&format!(
                    "Note: {shown} differs from the bundled default (project-owned config, kept by update)"
                ));
            }
        }
    }
}
