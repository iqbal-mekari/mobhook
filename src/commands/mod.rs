pub mod create;
pub mod diff_preset;
pub mod doctor;
pub mod fetch;
pub mod hook_run;
pub mod init;
pub mod list;
pub mod remove;
pub mod trust;
pub mod update;

use anyhow::Result;
use std::path::Path;

use crate::core::config::MobhookConfig;
use crate::core::hook_manager::{Applied, HookManager, PresetSource};
use crate::core::logger::Logger;
use crate::core::remote_sync::RemoteSync;
use crate::core::review;
use crate::core::trust as core_trust;
use crate::core::trust::{GitDirs, Recorded};
use crate::presets;

/// Shared by `init` and `update`: regenerate .mobhook/ without network access,
/// install/repair the dispatchers and record trust for what mobhook wrote.
pub fn regenerate(
    project_root: &Path,
    config: &MobhookConfig,
    logger: &Logger,
    config_authored: bool,
) -> Result<()> {
    let source = match &config.remote {
        None => PresetSource::Bundled,
        Some(remote) => match RemoteSync::new(logger).cached_files(remote)? {
            Some(files) => {
                logger.detail("Using verified cached remote rules (no network)");
                PresetSource::Remote(files)
            }
            None => {
                logger.warn(
                    "Remote rules are not cached for the configured remote.ref: existing preset scripts were kept as-is. Run \"mobhook fetch <preset>\" to refresh them from the remote.",
                );
                PresetSource::RemoteUnavailable
            }
        },
    };

    let mgr = HookManager::with_logger(project_root, logger);
    let builtin = presets::builtin_presets();
    let Applied { report, recorded } = mgr.apply(config, &builtin, &source, config_authored)?;

    if !report.from_remote.is_empty() {
        logger.detail(&format!(
            "{} file(s) written from remote rules",
            report.from_remote.len()
        ));
    }
    report_recorded(logger, project_root, &recorded);
    Ok(())
}

/// Explain what still needs `mobhook trust` after a command wrote files.
pub fn report_recorded(logger: &Logger, project_root: &Path, recorded: &Recorded) {
    if recorded.trusted {
        if recorded.first_setup {
            logger.info("Trusted the generated .mobhook/ content for this repository.");
        }
        return;
    }
    logger.line();
    logger.warn("Hooks will not run until you review and trust these changes:");
    if recorded.config_untrusted {
        logger.warn("  mobhook.yaml differs from every version you have trusted:");
        if let Ok(dirs) = GitDirs::locate(project_root) {
            let old = dirs.store().last_config();
            let new = core_trust::read_config(project_root).ok().flatten();
            if let Ok(lines) =
                review::content_diff(old.as_deref(), new.as_deref(), review::MAX_LINES_PER_FILE)
            {
                for l in lines {
                    logger.warn(&format!("    {l}"));
                }
            }
        }
    }
    if recorded.first_setup && !recorded.pending.is_empty() {
        logger.warn("  This repository contains hook files mobhook did not write:");
    }
    for line in recorded.pending.lines() {
        logger.warn(&line);
    }
    logger.warn("Review them, then run \"mobhook trust\" (it shows the full diff).");
}

/// Repair a stale setup if mobhook.yaml can be loaded; never fatal.
pub fn repair_quietly(project_root: &Path, logger: &Logger) {
    let path = project_root.join(core_trust::CONFIG_FILE);
    if let Ok(config) = MobhookConfig::load(&path) {
        if let Err(e) = HookManager::with_logger(project_root, logger).repair(&config) {
            logger.warn(&format!("Could not repair the hook setup: {e:#}"));
        }
    }
}
