pub mod create;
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
use crate::core::trust::Diff;
use crate::presets;

/// Shared by `init` and `update`: regenerate .mobhook/ without network access,
/// activate the dispatchers and record trust for what mobhook wrote.
pub fn regenerate(project_root: &Path, config: &MobhookConfig, logger: &Logger) -> Result<()> {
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
    let Applied {
        report,
        pending,
        bootstrapped,
    } = mgr.apply(config, &builtin, &source)?;

    if bootstrapped {
        logger.info(
            "Hooks now run through verified dispatchers: .mobhook/ was recorded as trusted for this worktree.",
        );
    }
    if !report.from_remote.is_empty() {
        logger.detail(&format!(
            "{} file(s) written from remote rules",
            report.from_remote.len()
        ));
    }
    report_pending(logger, &pending);
    Ok(())
}

/// Tell the user which .mobhook/ paths will not run until they are trusted.
pub fn report_pending(logger: &Logger, pending: &Diff) {
    if pending.is_empty() {
        return;
    }
    logger.line();
    logger.warn("These .mobhook/ paths are not trusted yet; hooks will refuse to run until you review them:");
    for line in pending.lines() {
        logger.warn(&line);
    }
    logger.warn("Review them (e.g. git log -p -- .mobhook/), then run \"mobhook trust\".");
}
