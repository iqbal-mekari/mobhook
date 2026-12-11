use anyhow::Result;
use clap::{Parser, Subcommand};
use std::ffi::OsString;

#[derive(Parser)]
#[command(name = "mobhook", version, about = "Mobile-first git hooks manager")]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Subcommand)]
pub enum Commands {
    /// Initialize mobhook: create mobhook.yaml and set up .mobhook/
    Init {
        /// Overwrite existing mobhook.yaml
        #[arg(short, long)]
        force: bool,
        /// Show detailed output
        #[arg(short, long)]
        verbose: bool,
        /// Project root to initialize (defaults to current directory)
        path: Option<String>,
    },
    /// Regenerate .mobhook/ from mobhook.yaml
    Update {
        /// Show detailed output
        #[arg(short, long)]
        verbose: bool,
    },
    /// Scaffold a new custom hook
    Create {
        /// Hook name (lowercase alphanumeric + hyphens)
        name: String,
    },
    /// Install a preset into .mobhook/ (syncs remote rules when configured)
    Fetch {
        /// Preset name to install
        preset: Option<String>,
        /// If remote rules cannot be synced, install the bundled preset files
        /// instead of failing
        #[arg(long)]
        allow_bundled_fallback: bool,
    },
    /// List available presets and custom hooks
    List,
    /// Review changes to .mobhook/ and mobhook.yaml, then trust them
    Trust {
        /// Trust without asking (non-interactive)
        #[arg(short, long)]
        yes: bool,
    },
    /// Show how a preset's config files differ from the bundled defaults
    DiffPreset {
        /// Preset name, e.g. security
        preset: String,
    },
    /// Remove mobhook entirely from the project
    Remove,
    /// Check required tools and validate configuration
    Doctor,
    /// Run a hook after verifying .mobhook/ (called by the git hook dispatchers)
    #[command(hide = true)]
    HookRun {
        /// Git hook type, e.g. pre-push
        hook_type: String,
        /// Arguments passed by git
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<OsString>,
    },
}

pub fn run() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Init {
            force,
            verbose,
            path,
        } => crate::commands::init::run(force, verbose, path),
        Commands::Update { verbose } => crate::commands::update::run(verbose),
        Commands::Create { name } => crate::commands::create::run(&name),
        Commands::Fetch {
            preset,
            allow_bundled_fallback,
        } => crate::commands::fetch::run(preset, allow_bundled_fallback),
        Commands::List => crate::commands::list::run(),
        Commands::Trust { yes } => crate::commands::trust::run(yes),
        Commands::DiffPreset { preset } => crate::commands::diff_preset::run(&preset),
        Commands::Remove => crate::commands::remove::run(),
        Commands::Doctor => crate::commands::doctor::run(),
        Commands::HookRun { hook_type, args } => crate::commands::hook_run::run(&hook_type, args),
    }
}
