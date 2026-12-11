use anyhow::Result;
use std::process;

use crate::core::config::MobhookConfig;
use crate::core::logger::Logger;

pub fn run(verbose: bool) -> Result<()> {
    let logger = Logger::new(verbose);
    logger.header("mobhook update");

    let project_root = std::env::current_dir()?;
    let config_path = project_root.join("mobhook.yaml");

    if !config_path.exists() {
        logger.error("mobhook.yaml not found. Run \"mobhook init\" first.");
        process::exit(1);
    }

    let config = MobhookConfig::load(&config_path)?;

    logger.info("Regenerating .mobhook/ from mobhook.yaml...");
    super::regenerate(&project_root, &config, &logger, false)?;

    logger.line();
    logger.success("Update complete!");
    Ok(())
}
