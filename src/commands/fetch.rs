use anyhow::{Context, Result};
use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::process;

use crate::core::config::MobhookConfig;
use crate::core::logger::Logger;
use crate::core::preset::install_preset_files;
use crate::core::remote_sync::RemoteSync;
use crate::core::trust::{self, GitDirs, RecordInputs};
use crate::presets;

pub fn run(preset_name: Option<String>, allow_bundled_fallback: bool) -> Result<()> {
    let logger = Logger::new(false);
    let project_root = std::env::current_dir()?;
    let available_names = presets::builtin_preset_names();

    let name = match preset_name {
        Some(n) => n,
        None => {
            logger.error("Usage: mobhook fetch <preset_name>");
            logger.info("Available presets:");
            for n in &available_names {
                logger.info(&format!("  - {n}"));
            }
            process::exit(64);
        }
    };

    let hooks_dir = project_root.join(".mobhook");
    logger.header("mobhook fetch");

    if !fs::symlink_metadata(&hooks_dir)
        .map(|m| m.is_dir())
        .unwrap_or(false)
    {
        logger.error(".mobhook/ not found (or not a directory). Run \"mobhook init\" first.");
        process::exit(1);
    }

    let Some(preset) = presets::find_builtin_preset(&name) else {
        logger.error(&format!(
            "Unknown preset \"{name}\". Available presets: {}",
            available_names.join(", ")
        ));
        process::exit(64);
    };

    let config_path = project_root.join("mobhook.yaml");
    let config = if config_path.exists() {
        Some(MobhookConfig::load(&config_path)?)
    } else {
        None
    };

    // With a remote configured, a sync failure is an error: silently falling
    // back to the bundled files would ignore the organisation's pinned rules.
    let remote_files: Option<HashMap<String, PathBuf>> =
        match config.as_ref().and_then(|c| c.remote.as_ref()) {
            None => None,
            Some(remote) => match RemoteSync::new(&logger).sync_and_get_files(remote) {
                Ok(files) => Some(files),
                Err(e) if allow_bundled_fallback => {
                    logger.warn(&format!(
                        "Remote sync failed, installing bundled preset files (--allow-bundled-fallback): {e:#}"
                    ));
                    None
                }
                Err(e) => {
                    return Err(e).context(
                        "Remote sync failed; nothing was installed. Fix the remote, or re-run with --allow-bundled-fallback to install the bundled preset files instead",
                    )
                }
            },
        };

    super::repair_quietly(&project_root, &logger);
    let base = GitDirs::locate(&project_root).ok().and_then(|dirs| {
        let tree = trust::scan(&project_root).ok()?;
        (tree.untrusted.is_empty() && dirs.store().has_tree(&tree.entries)).then_some(tree.entries)
    });

    let dest_dir = hooks_dir.join(&name);
    let existed = dest_dir.exists();
    let report = install_preset_files(preset.as_ref(), &dest_dir, remote_files.as_ref(), false)?;

    if existed {
        logger.success(&format!(
            "Refreshed preset scripts in .mobhook/{name}/ (existing config files were kept)"
        ));
    } else {
        logger.success(&format!("Installed preset \"{name}\" to .mobhook/{name}/"));
    }
    for f in &report.remote {
        logger.info(&format!("  from remote rules: .mobhook/{name}/{f}"));
    }
    for f in &report.upgraded {
        logger.success(&format!(
            "Replaced outdated bundled .mobhook/{name}/{f} with the current default (it was never customised)"
        ));
    }

    // Bundled content is mobhook's own; remote-sourced files need review.
    let written: Vec<String> = report
        .bundled
        .iter()
        .map(|f| format!(".mobhook/{name}/{f}"))
        .collect();
    let written_configs: Vec<String> = written
        .iter()
        .filter(|p| !p.ends_with(".sh"))
        .cloned()
        .collect();
    let recorded = trust::record(
        &project_root,
        RecordInputs {
            written: &written,
            written_configs: &written_configs,
            removed: &[],
            reads_config: config.is_some(),
            config_authored: false,
            base,
        },
    )?;
    super::report_recorded(&logger, &project_root, &recorded);

    let already_in_config = config
        .as_ref()
        .map(|c| c.installed_presets().contains(&name))
        .unwrap_or(false);

    logger.line();
    if already_in_config {
        logger.success(&format!(
            "Preset \"{name}\" already in mobhook.yaml -- run \"mobhook update\" to regenerate hooks."
        ));
    } else {
        logger.info(&format!(
            "Add \"{name}\" to mobhook.yaml under the desired hook type:"
        ));
        logger.info("");
        logger.info("  hooks:");
        logger.info("    pre-push:");
        logger.info("      order:");
        logger.info(&format!("        - {name}"));
        logger.info("");
        logger.info("Then run \"mobhook update\" to regenerate hooks.");
    }

    Ok(())
}
