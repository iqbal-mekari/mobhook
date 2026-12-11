use anyhow::Result;
use std::fs;
use std::process;

use crate::core::logger::Logger;
use crate::core::preset::{config_state, reviewed_marker, ConfigState};
use crate::core::review;
use crate::presets;

/// Show how the project's preset config files differ from the current
/// bundled defaults, so a customised config can be reviewed.
pub fn run(name: &str) -> Result<()> {
    let logger = Logger::new(false);
    let Some(preset) = presets::find_builtin_preset(name) else {
        logger.error(&format!(
            "Unknown preset \"{name}\". Available presets: {}",
            presets::builtin_preset_names().join(", ")
        ));
        process::exit(64);
    };
    let root = std::env::current_dir()?;
    logger.header(&format!("mobhook diff-preset {name}"));
    for file in preset.files() {
        let rel = &file.relative_path;
        if rel.ends_with(".sh") {
            continue;
        }
        let shown = format!(".mobhook/{name}/{rel}");
        let current = match fs::read(root.join(".mobhook").join(name).join(rel)) {
            Ok(c) => c,
            Err(_) => {
                logger.info(&format!(
                    "{shown}: not present (installed by \"mobhook update\")"
                ));
                continue;
            }
        };
        let state = config_state(name, rel, file.content, &current);
        logger.info(&format!("=== {shown}: {}", describe(state)));
        if state != ConfigState::Current {
            println!("    (- bundled default, + your project)");
            for l in review::content_diff(Some(file.content), Some(&current), 10_000)? {
                println!("    {l}");
            }
        }
        logger.line();
    }
    logger.info(&format!(
        "After reviewing a customised file against the default, make its first line:\n  {}",
        reviewed_marker()
    ));
    Ok(())
}

fn describe(state: ConfigState) -> &'static str {
    match state {
        ConfigState::Current => "matches the current bundled default",
        ConfigState::OldBundled => "an older bundled default (\"mobhook update\" replaces it)",
        ConfigState::Reviewed => "customised, marked as reviewed for this mobhook version",
        ConfigState::Customised => "customised, NOT reviewed against the current default",
    }
}
