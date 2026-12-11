use anyhow::{Context, Result};
use std::fs;
use std::path::PathBuf;

use crate::core::config::MobhookConfig;
use crate::core::hook_manager::HookManager;
use crate::core::logger::Logger;
use crate::core::tools;

pub fn run(force: bool, verbose: bool, path: Option<String>) -> Result<()> {
    let logger = Logger::new(verbose);
    let project_root = match path {
        Some(p) => PathBuf::from(&p)
            .canonicalize()
            .with_context(|| format!("Project path {p:?} does not exist"))?,
        None => std::env::current_dir()?,
    };

    logger.header("mobhook init");

    // Validate before writing anything (no stray mobhook.yaml outside a repo).
    let mgr = HookManager::with_logger(&project_root, &logger);
    mgr.validate_git_repo()?;

    let config_path = project_root.join("mobhook.yaml");
    let mut authored = false;
    if config_path.exists() {
        if force {
            fs::write(&config_path, MobhookConfig::default_yaml())?;
            authored = true;
            logger.success("Recreated mobhook.yaml (--force)");
        } else {
            logger.info("mobhook.yaml already exists -- using existing config.");
            logger.info("Use --force to overwrite with defaults.");
        }
    } else {
        fs::write(&config_path, MobhookConfig::default_yaml())?;
        authored = true;
        logger.success("Created mobhook.yaml");
    }

    logger.line();

    let config = MobhookConfig::load(&config_path)?;

    logger.info("Generating .mobhook/ hooks...");
    super::regenerate(&project_root, &config, &logger, authored)?;
    mgr.setup()?;

    // Remote rules are only fetched by `mobhook fetch`, which syncs on demand.
    if config.remote.is_some() {
        logger.detail("Remote rules will be synced by \"mobhook fetch\"");
    }

    logger.line();
    check_required_tools(&logger);

    logger.line();
    logger.success("mobhook initialized successfully!");
    logger.line();
    logger.info("Edit mobhook.yaml to configure hooks, then run:");
    logger.info("  mobhook update -- regenerate .mobhook/ from mobhook.yaml");
    logger.info("  mobhook create -- scaffold a new custom hook template");
    logger.info("  mobhook trust  -- review and trust changes to .mobhook/ (e.g. after a pull)");
    logger.info("  mobhook remove -- fully remove mobhook from the project");
    logger.info("To skip hooks: git push --no-verify");
    logger.info("To skip hooks for a command or session: MOBHOOK=0");

    Ok(())
}

fn check_required_tools(logger: &Logger) {
    logger.info("Checking required tools...");
    logger.line();

    for (name, preset, hint) in tools::PRESET_TOOLS {
        match tools::find_tool(name) {
            Some(path) => logger.success(&format!("{name} found at {}", path.display())),
            None => {
                logger.warn(&format!(
                    "{name} not found on PATH (needed by the {preset} preset)"
                ));
                logger.detail(&format!("  install: {hint}"));
            }
        }
    }
}
