use anyhow::{Context, Result};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use super::config::{HookEntry, HookMode, MobhookConfig};
use super::logger::Logger;
use super::preset::{ensure_real_dir, install_preset_files, write_atomic, Preset};
use super::trust::{
    self, dispatcher_script, is_dispatcher, GitDirs, RecordInputs, Recorded, HOOKS_DIR_NAME,
};
use super::validate::{ensure_path_component, is_supported_hook_type};

/// Deepest directory level copied when rebuilding .mobhook/.
const MAX_COPY_DEPTH: usize = 32;

/// Where built-in preset files come from during regeneration.
pub enum PresetSource {
    /// Only the presets compiled into mobhook (no remote configured).
    Bundled,
    /// Verified remote rules from the local cache (no network).
    Remote(HashMap<String, PathBuf>),
    /// A remote is configured but no verified cache exists: existing preset
    /// scripts are kept, missing ones come from the bundle.
    RemoteUnavailable,
}

/// What a regeneration wrote; paths are relative to the project root.
#[derive(Debug, Default)]
pub struct RunReport {
    /// Generated hook files and bundled preset files: content from mobhook itself.
    pub written: Vec<String>,
    /// Generated hook files deleted because their hook type is no longer configured.
    pub removed: Vec<String>,
    /// Preset files written from synced remote rules.
    pub from_remote: Vec<String>,
    /// Preset scripts left unchanged because remote rules were not available.
    pub kept: Vec<String>,
    /// Preset config files replaced because they were an unmodified older
    /// bundled version.
    pub upgraded: Vec<String>,
    /// Subset of `written` that are project-owned preset config files.
    pub written_configs: Vec<String>,
}

/// Result of `apply`: the regeneration plus what still awaits `mobhook trust`.
pub struct Applied {
    pub report: RunReport,
    pub recorded: Recorded,
}

pub struct HookManager<'a> {
    project_root: PathBuf,
    logger: Option<&'a Logger>,
}

impl<'a> HookManager<'a> {
    pub fn new(project_root: &Path) -> Self {
        Self {
            project_root: project_root.to_path_buf(),
            logger: None,
        }
    }

    pub fn with_logger(project_root: &Path, logger: &'a Logger) -> Self {
        Self {
            project_root: project_root.to_path_buf(),
            logger: Some(logger),
        }
    }

    pub fn hooks_dir(&self) -> PathBuf {
        self.project_root.join(HOOKS_DIR_NAME)
    }

    fn log_success(&self, msg: &str) {
        if let Some(l) = self.logger {
            l.success(msg);
        }
    }

    fn log_info(&self, msg: &str) {
        if let Some(l) = self.logger {
            l.info(msg);
        }
    }

    fn log_warn(&self, msg: &str) {
        if let Some(l) = self.logger {
            l.warn(msg);
        }
    }

    /// Validate this is a git repository (the root of a work tree).
    pub fn validate_git_repo(&self) -> Result<()> {
        let git_dir = self.project_root.join(".git");
        if fs::symlink_metadata(&git_dir).is_err() {
            anyhow::bail!("Not a git repository: {}", self.project_root.display());
        }
        Ok(())
    }

    /// One-time git setup: make git use its default hooks dir and update .gitignore.
    pub fn setup(&self) -> Result<()> {
        self.validate_git_repo()?;
        let dirs = GitDirs::locate(&self.project_root)?;
        self.fix_hooks_path(&dirs, true)?;
        self.ensure_gitignore_entry(".hook-reports/")?;
        self.remove_gitignore_entry(".mobhook/")?;
        Ok(())
    }

    /// Regenerate .mobhook/ from config using only the bundled presets.
    pub fn run(&self, config: &MobhookConfig, presets: &[Box<dyn Preset>]) -> Result<RunReport> {
        self.run_with(config, presets, &PresetSource::Bundled)
    }

    /// Regenerate .mobhook/ from config. The new tree is built in a temp dir
    /// inside the project (same filesystem) and swapped in only when complete,
    /// so a failure leaves the existing hooks untouched.
    ///
    /// Kept: every step directory and other file under .mobhook/, referenced
    /// or not. Rewritten: generated hook files and built-in preset scripts.
    /// Preset config files are written only when missing.
    pub fn run_with(
        &self,
        config: &MobhookConfig,
        presets: &[Box<dyn Preset>],
        source: &PresetSource,
    ) -> Result<RunReport> {
        self.validate_git_repo()?;
        // Configs can be built in code, not only parsed: re-check before any fs write.
        config.validate()?;

        let hooks_dir = self.hooks_dir();
        let existed = match fs::symlink_metadata(&hooks_dir) {
            Ok(m) if m.file_type().is_symlink() => {
                anyhow::bail!("Refusing to use .mobhook/: it is a symlink")
            }
            Ok(m) if !m.is_dir() => anyhow::bail!("Refusing to use .mobhook/: not a directory"),
            Ok(_) => true,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
            Err(e) => return Err(e).context("Failed to read .mobhook/"),
        };

        let configured: BTreeSet<&str> = config
            .hooks
            .iter()
            .filter(|(_, h)| !h.order.is_empty())
            .map(|(t, _)| t.as_str())
            .collect();
        for hook_type in &configured {
            ensure_path_component("hook type", hook_type)?;
        }

        let build = tempfile::Builder::new()
            .prefix(".mobhook-build-")
            .tempdir_in(&self.project_root)
            .context("Failed to create build dir for .mobhook/")?;
        let b = build.path();
        fs::set_permissions(b, fs::Permissions::from_mode(0o755))?;

        let mut report = RunReport::default();

        // 1. Carry over everything except generated hook files.
        if existed {
            let mut entries: Vec<_> = fs::read_dir(&hooks_dir)?.collect::<std::io::Result<_>>()?;
            entries.sort_by_key(|e| e.file_name());
            for entry in entries {
                let os_name = entry.file_name();
                let name = os_name
                    .to_str()
                    .with_context(|| format!("Unsupported file name in .mobhook/: {os_name:?}"))?;
                let rel = format!("{HOOKS_DIR_NAME}/{name}");
                let ft = entry.file_type()?;
                if is_supported_hook_type(name) {
                    if !ft.is_file() {
                        anyhow::bail!(
                            "{rel} must be a regular file: that name is reserved for the generated {name} hook"
                        );
                    }
                    if !configured.contains(name) {
                        report.removed.push(rel);
                    }
                    continue;
                }
                copy_tree(&entry.path(), &b.join(name), &rel, 0)?;
            }
        }

        // 2. Built-in presets: referenced ones, plus any already present.
        let referenced = self.collect_step_names(config);
        for preset in presets {
            let name = preset.name();
            ensure_path_component("preset name", name)?;
            let dir = b.join(name);
            let present = dir.exists();
            if !referenced.contains(name) && !present {
                continue;
            }
            let (remote, keep) = match source {
                PresetSource::Bundled => (None, false),
                PresetSource::Remote(files) => (Some(files), false),
                PresetSource::RemoteUnavailable => (None, true),
            };
            let r = install_preset_files(preset.as_ref(), &dir, remote, keep)?;
            let prefix = format!("{HOOKS_DIR_NAME}/{name}/");
            report
                .written
                .extend(r.bundled.iter().map(|f| format!("{prefix}{f}")));
            report.written_configs.extend(
                r.bundled
                    .iter()
                    .filter(|f| !f.ends_with(".sh"))
                    .map(|f| format!("{prefix}{f}")),
            );
            report
                .from_remote
                .extend(r.remote.iter().map(|f| format!("{prefix}{f}")));
            report
                .kept
                .extend(r.kept.iter().map(|f| format!("{prefix}{f}")));
            for f in &r.upgraded {
                self.log_success(&format!(
                    "Replaced outdated bundled .mobhook/{name}/{f} with the current default (it was never customised)"
                ));
                report.upgraded.push(format!("{prefix}{f}"));
            }
            if !present {
                self.log_success(&format!("Installed preset '{name}/' to .mobhook/"));
            }
        }

        // 3. Every referenced step must have a runnable script.sh.
        for (hook_type, hook) in &config.hooks {
            for entry in &hook.order {
                let script = b.join(&entry.name).join("script.sh");
                match fs::symlink_metadata(&script) {
                    Ok(m) if m.file_type().is_file() => {
                        // No symlinks exist anywhere in the build tree (copy_tree
                        // refuses them), so this chmod stays inside the project.
                        fs::set_permissions(&script, fs::Permissions::from_mode(0o755))?;
                    }
                    _ => anyhow::bail!(
                        "Step '{}' under '{hook_type}' has no .mobhook/{}/script.sh. Create it with \"mobhook create {}\" or remove it from mobhook.yaml.",
                        entry.name,
                        entry.name,
                        entry.name
                    ),
                }
            }
        }

        // 4. Generated hook files.
        for (hook_type, hook) in &config.hooks {
            if hook.order.is_empty() {
                continue;
            }
            let script = self.generate_hook_script(hook_type, &hook.order, config.mode);
            write_atomic(b, hook_type, script.as_bytes(), true)?;
            report.written.push(format!("{HOOKS_DIR_NAME}/{hook_type}"));
            let names: Vec<&str> = hook.order.iter().map(|e| e.name.as_str()).collect();
            self.log_success(&format!(
                "Generated {} hook ({} step(s): {})",
                hook_type,
                hook.order.len(),
                names.join(" -> "),
            ));
        }

        // 5. Swap the finished tree into place.
        let staged = build.keep();
        if let Err(e) = self.swap_in(&staged, &hooks_dir, existed) {
            fs::remove_dir_all(&staged).ok();
            return Err(e);
        }
        Ok(report)
    }

    fn swap_in(&self, staged: &Path, hooks_dir: &Path, existed: bool) -> Result<()> {
        if !existed {
            return fs::rename(staged, hooks_dir).context("Failed to install .mobhook/");
        }
        let old_parent = tempfile::Builder::new()
            .prefix(".mobhook-old-")
            .tempdir_in(&self.project_root)
            .context("Failed to create swap dir")?
            .keep();
        let old = old_parent.join("mobhook");
        fs::rename(hooks_dir, &old).context("Failed to move the old .mobhook/ aside")?;
        if let Err(e) = fs::rename(staged, hooks_dir) {
            // Put the previous hooks back before reporting the error.
            fs::rename(&old, hooks_dir).ok();
            fs::remove_dir_all(&old_parent).ok();
            return Err(e).context("Failed to install the new .mobhook/");
        }
        if let Err(e) = fs::remove_dir_all(&old_parent) {
            self.log_warn(&format!("Could not remove {}: {e}", old_parent.display()));
        }
        Ok(())
    }

    /// Make git use its default hooks dir and install one dispatcher per
    /// configured hook type there. Also repairs a stale or legacy setup.
    pub fn activate(&self, config: &MobhookConfig) -> Result<()> {
        let dirs = GitDirs::locate(&self.project_root)?;
        self.fix_hooks_path(&dirs, true)?;
        self.install_dispatchers(&dirs, config, true)?;
        let legacy = dirs.legacy_dispatcher_dir();
        if legacy.is_dir() {
            fs::remove_dir_all(&legacy).ok();
        }
        Ok(())
    }

    /// True when mobhook has been set up in this repository before (state
    /// dir, a dispatcher, or a mobhook-managed core.hooksPath).
    pub fn is_installed(&self) -> Result<bool> {
        let dirs = GitDirs::locate(&self.project_root)?;
        if dirs.state_dir().exists() {
            return Ok(true);
        }
        if self
            .local_hooks_path()?
            .is_some_and(|v| is_mobhook_hooks_path(&v))
        {
            return Ok(true);
        }
        Ok(crate::core::validate::SUPPORTED_HOOK_TYPES
            .iter()
            .any(|t| fs::read(dirs.hooks_dir().join(t)).is_ok_and(|c| is_dispatcher(&c))))
    }

    /// Repair a stale setup. With a trusted mobhook.yaml this is `activate`
    /// (missing dispatchers are re-added); otherwise `repair_existing`.
    pub fn repair(&self) -> Result<()> {
        if !self.is_installed()? {
            return Ok(());
        }
        let dirs = GitDirs::locate(&self.project_root)?;
        let trusted = trust::read_config(&self.project_root)?
            .filter(|c| dirs.store().has_config(c))
            .and_then(|c| MobhookConfig::parse(&String::from_utf8_lossy(&c)).ok());
        match trusted {
            Some(config) => self.activate(&config),
            None => self.repair_existing(),
        }
    }

    /// Repair a stale setup WITHOUT using an untrusted mobhook.yaml: migrate a legacy or
    /// moved mobhook core.hooksPath and rewrite the dispatchers that already
    /// exist (content, binary path). Dispatchers are only added or removed,
    /// and user hooks only backed up, from a trusted mobhook.yaml (`activate`
    /// via update/init/trust), so an untrusted branch config cannot switch a
    /// gate off or displace hooks.
    pub fn repair_existing(&self) -> Result<()> {
        if !self.is_installed()? {
            return Ok(());
        }
        let dirs = GitDirs::locate(&self.project_root)?;
        self.fix_hooks_path(&dirs, false)?;
        let dir = dirs.hooks_dir();
        let bin = trust::stable_binary_path(&dirs.repo_roots());
        for hook_type in crate::core::validate::SUPPORTED_HOOK_TYPES {
            let path = dir.join(hook_type);
            let is_ours = fs::symlink_metadata(&path).is_ok_and(|m| m.file_type().is_file())
                && fs::read(&path).is_ok_and(|c| is_dispatcher(&c));
            if !is_ours {
                continue;
            }
            let Some(bin) = bin.as_deref() else {
                self.log_warn(
                    "mobhook is running from inside this repository: dispatchers were not rewritten",
                );
                return Ok(());
            };
            let script = dispatcher_script(hook_type, Some(bin));
            if fs::read(&path).ok().as_deref() != Some(script.as_bytes()) {
                write_atomic(&dir, hook_type, script.as_bytes(), true)?;
                self.log_success(&format!("Repaired dispatcher .git/hooks/{hook_type}"));
            }
        }
        let legacy = dirs.legacy_dispatcher_dir();
        if legacy.is_dir() {
            fs::remove_dir_all(&legacy).ok();
        }
        Ok(())
    }

    /// Regenerate, record trust, then install the dispatchers: mobhook's own
    /// output is trusted only when the mobhook.yaml it was generated from is
    /// trusted and every other file matches the last trusted state. With an
    /// untrusted mobhook.yaml only existing dispatchers are repaired.
    pub fn apply(
        &self,
        config: &MobhookConfig,
        presets: &[Box<dyn Preset>],
        source: &PresetSource,
        config_authored: bool,
    ) -> Result<Applied> {
        let dirs = GitDirs::locate(&self.project_root)?;
        let store = dirs.store();
        store.import_legacy()?;
        let pre = trust::scan(&self.project_root)?;
        let base =
            (pre.untrusted.is_empty() && store.has_tree(&pre.entries)).then_some(pre.entries);

        let report = self.run_with(config, presets, source)?;
        let recorded = trust::record(
            &self.project_root,
            RecordInputs {
                written: &report.written,
                written_configs: &report.written_configs,
                removed: &report.removed,
                reads_config: true,
                config_authored,
                base,
            },
        )?;
        let config_trusted =
            trust::read_config(&self.project_root)?.is_some_and(|c| store.has_config(&c));
        if config_trusted {
            self.activate(config)?;
        } else {
            // Untrusted config: add missing dispatchers (they refuse until
            // trust), never remove one or move a user hook.
            self.repair_existing()?;
            self.install_dispatchers(&dirs, config, false)?;
        }
        Ok(Applied { report, recorded })
    }

    /// Remove .mobhook/, the dispatchers and all mobhook state, restoring any
    /// hook files and core.hooksPath that existed before mobhook.
    pub fn uninstall(&self) -> Result<()> {
        self.validate_git_repo()?;

        let hooks_dir = self.hooks_dir();
        match fs::symlink_metadata(&hooks_dir) {
            Ok(m) if m.file_type().is_symlink() || !m.is_dir() => {
                fs::remove_file(&hooks_dir)?;
                self.log_success("Removed .mobhook");
            }
            Ok(_) => {
                fs::remove_dir_all(&hooks_dir)?;
                self.log_success("Removed .mobhook/ directory");
            }
            Err(_) => self.log_warn(".mobhook/ not found -- nothing to remove"),
        }

        let dirs = GitDirs::locate(&self.project_root)?;
        let backups = dirs.backup_hooks_dir();
        for hook_type in crate::core::validate::SUPPORTED_HOOK_TYPES {
            let path = dirs.hooks_dir().join(hook_type);
            if fs::read(&path).is_ok_and(|c| is_dispatcher(&c)) {
                fs::remove_file(&path)
                    .with_context(|| format!("Failed to remove {}", path.display()))?;
            }
            let backup = backups.join(hook_type);
            if fs::symlink_metadata(&backup).is_err() {
                continue;
            }
            if fs::symlink_metadata(&path).is_err() {
                fs::rename(&backup, &path)
                    .with_context(|| format!("Failed to restore {}", path.display()))?;
                self.log_success(&format!("Restored your previous .git/hooks/{hook_type}"));
            } else {
                // Another tool wrote this hook since: keep both.
                let kept = free_name(&dirs.hooks_dir(), &format!("{hook_type}.mobhook-backup"));
                fs::rename(&backup, &kept)
                    .with_context(|| format!("Failed to keep {}", kept.display()))?;
                self.log_warn(&format!(
                    ".git/hooks/{hook_type} was replaced by another tool; your earlier hook was kept as {}",
                    kept.display()
                ));
            }
        }
        self.log_success("Removed the hook dispatchers");

        self.restore_hooks_path(&dirs)?;

        let state = dirs.state_dir();
        if state.exists() {
            fs::remove_dir_all(&state)
                .with_context(|| format!("Failed to remove {}", state.display()))?;
        }
        fs::remove_dir_all(dirs.worktree_state_dir()).ok();
        if let Ok(worktrees) = fs::read_dir(dirs.common_dir.join("worktrees")) {
            for wt in worktrees.flatten() {
                fs::remove_dir_all(wt.path().join("mobhook")).ok();
            }
        }
        Ok(())
    }

    /// Generate a combined bash script for a hook type.
    ///
    /// Names are validated at config parse time; every config-derived value is
    /// still emitted single-quoted so it can never be evaluated by bash.
    /// All status output goes to stderr: git reads some hooks' stdout as data
    /// (fsmonitor-watchman). git's stdin (e.g. pre-push ref lines) is captured
    /// once to a private temp file and replayed to every step.
    pub fn generate_hook_script(
        &self,
        hook_type: &str,
        steps: &[HookEntry],
        global_mode: HookMode,
    ) -> String {
        let total = steps.len();
        let has_any_warning = steps
            .iter()
            .any(|s| s.effective_mode(global_mode) == HookMode::Warning);

        let mut buf = String::new();
        buf.push_str("#!/bin/bash\n");
        buf.push_str("# Generated by mobhook -- do not edit manually.\n");
        buf.push_str("# Regenerate with: mobhook update\n\n");
        buf.push_str("set -e\n\n");
        buf.push_str("# MOBHOOK=0 skips all mobhook hooks.\n");
        buf.push_str("if [ \"${MOBHOOK:-}\" = \"0\" ]; then\n");
        buf.push_str(&format!(
            "  echo {} >&2\n",
            sh_quote(&format!("mobhook: MOBHOOK=0, skipping {hook_type} hook"))
        ));
        buf.push_str("  exit 0\nfi\n\n");
        buf.push_str("HOOK_DIR=\"$(cd \"$(dirname \"$0\")\" && pwd)\"\n");
        buf.push_str("RED='\\033[0;31m'\n");
        buf.push_str("GREEN='\\033[0;32m'\n");
        buf.push_str("YELLOW='\\033[0;33m'\n");
        buf.push_str("BLUE='\\033[0;34m'\n");
        buf.push_str("NC='\\033[0m'\n\n");

        buf.push_str("# Capture git's stdin once; every step gets the same full input.\n");
        buf.push_str("MOBHOOK_STDIN=\"$(mktemp \"${TMPDIR:-/tmp}/mobhook-stdin.XXXXXX\")\"\n");
        buf.push_str("trap 'rm -f \"$MOBHOOK_STDIN\"' EXIT\n");
        buf.push_str("trap 'exit 129' HUP\ntrap 'exit 130' INT\ntrap 'exit 143' TERM\n");
        buf.push_str("if [ ! -t 0 ]; then\n  cat > \"$MOBHOOK_STDIN\"\nfi\n");

        if has_any_warning {
            buf.push_str("\nWARN_COUNT=0\n");
        }
        buf.push('\n');

        for (i, entry) in steps.iter().enumerate() {
            let num = i + 1;
            let effective_mode = entry.effective_mode(global_mode);

            let name = sh_quote(&entry.name);

            buf.push_str(&format!(
                "echo -e \"${{BLUE}}\"{}\"${{NC}}\" >&2\n",
                sh_quote(&format!("[{num}/{total}] {hook_type} -> {}", entry.name)),
            ));
            buf.push_str("set +e\n");
            buf.push_str(&format!(
                "\"$HOOK_DIR\"/{} \"$@\" < \"$MOBHOOK_STDIN\"\n",
                sh_quote(&format!("{}/script.sh", entry.name))
            ));
            buf.push_str("EXIT_CODE=$?\n");
            buf.push_str("set -e\n");
            buf.push_str("if [ $EXIT_CODE -ne 0 ]; then\n");
            // A missing or non-executable script is never just a warning.
            buf.push_str("  if [ $EXIT_CODE -eq 126 ] || [ $EXIT_CODE -eq 127 ]; then\n");
            buf.push_str(&format!(
                "    echo -e \"${{RED}}FAIL: \"{name}\" could not run (exit $EXIT_CODE: script missing or not executable). Aborting.${{NC}}\" >&2\n",
            ));
            buf.push_str("    exit $EXIT_CODE\n");
            buf.push_str("  fi\n");

            if effective_mode == HookMode::Warning {
                buf.push_str(&format!(
                    "  echo -e \"${{YELLOW}}WARNING: \"{name}\" failed (exit $EXIT_CODE). Continuing in warning mode.${{NC}}\" >&2\n",
                ));
                buf.push_str("  WARN_COUNT=$((WARN_COUNT + 1))\n");
            } else {
                buf.push_str(&format!(
                    "  echo -e \"${{RED}}FAIL: \"{name}\" failed (exit $EXIT_CODE). Aborting.${{NC}}\" >&2\n",
                ));
                buf.push_str("  exit $EXIT_CODE\n");
            }
            buf.push_str("else\n");
            buf.push_str(&format!(
                "  echo -e \"${{GREEN}}OK \"{name}\" done${{NC}}\" >&2\n"
            ));
            buf.push_str("fi\n\n");
        }

        if has_any_warning {
            buf.push_str("if [ $WARN_COUNT -gt 0 ]; then\n");
            buf.push_str("  echo -e \"${YELLOW}[WARN] $WARN_COUNT step(s) had issues but were non-blocking.${NC}\" >&2\n");
            buf.push_str("fi\n\n");
        }

        buf
    }

    fn collect_step_names(&self, config: &MobhookConfig) -> HashSet<String> {
        config
            .hooks
            .values()
            .flat_map(|h| h.order.iter().map(|e| e.name.clone()))
            .collect()
    }

    fn git(&self, args: &[&str]) -> Result<std::process::Output> {
        Command::new("git")
            .arg("-C")
            .arg(&self.project_root)
            .args(args)
            .output()
            .context("Failed to run git")
    }

    /// core.hooksPath from the repository's own config (not global/system).
    pub fn local_hooks_path(&self) -> Result<Option<String>> {
        let out = self.git(&["config", "--local", "--get", "core.hooksPath"])?;
        match out.status.code() {
            Some(0) => Ok(Some(
                String::from_utf8_lossy(&out.stdout)
                    .trim_end_matches('\n')
                    .to_string(),
            )),
            Some(1) => Ok(None),
            _ => anyhow::bail!(
                "git config --get core.hooksPath failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ),
        }
    }

    fn git_config_set(&self, value: Option<&str>) -> Result<()> {
        let out = match value {
            Some(v) => self.git(&["config", "--local", "core.hooksPath", v])?,
            None => self.git(&["config", "--local", "--unset", "core.hooksPath"])?,
        };
        // 5 = tried to unset a value that does not exist.
        if !out.status.success() && !(value.is_none() && out.status.code() == Some(5)) {
            anyhow::bail!(
                "Failed to update core.hooksPath: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        Ok(())
    }

    /// The hooks directory git will actually use (honours core.hooksPath from
    /// any config scope).
    pub fn effective_hooks_dir(&self) -> Result<PathBuf> {
        use std::os::unix::ffi::OsStringExt;
        let out = self.git(&["rev-parse", "--git-path", "hooks"])?;
        if !out.status.success() {
            anyhow::bail!(
                "git rev-parse --git-path hooks failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        let mut bytes = out.stdout;
        if bytes.last() == Some(&b'\n') {
            bytes.pop();
        }
        let path = PathBuf::from(std::ffi::OsString::from_vec(bytes));
        let path = if path.is_absolute() {
            path
        } else {
            self.project_root.join(path)
        };
        Ok(path.canonicalize().unwrap_or(path))
    }

    /// True when `value` (a local core.hooksPath) was set by mobhook.
    fn is_ours(&self, dirs: &GitDirs, value: &str) -> bool {
        let p = Path::new(value);
        is_mobhook_hooks_path(value)
            || (dirs.hooks_path_override_file().exists()
                && p.is_absolute()
                && p.file_name().is_some_and(|n| n == "hooks")
                && p.parent()
                    .and_then(|d| d.file_name())
                    .is_some_and(|n| n.to_string_lossy().ends_with(".git")))
    }

    /// Leave core.hooksPath unset so git uses <git-common-dir>/hooks, which
    /// survives moving the checkout. Migrates mobhook's own earlier settings
    /// (`.mobhook`, the 0.5.0-rc.1 absolute dispatcher dir); a foreign value
    /// is saved and restored by `mobhook remove`. Only when a global or system
    /// core.hooksPath would override the default dir is a local absolute
    /// value set (repaired by every mobhook command if the repo moves).
    fn fix_hooks_path(&self, dirs: &GitDirs, full: bool) -> Result<()> {
        let hooks = dirs.hooks_dir();
        ensure_real_dir(&hooks)?;
        let hooks_canon = hooks.canonicalize().unwrap_or(hooks.clone());

        match self.local_hooks_path()? {
            Some(v) if self.is_ours(dirs, &v) => {
                if Path::new(&v) != hooks_canon {
                    self.git_config_set(None)?;
                    self.log_info(&format!(
                        "Migrated hooks: removed core.hooksPath={v}; git now runs mobhook's dispatchers from {}",
                        hooks.display()
                    ));
                }
            }
            Some(v) if !full => {
                self.log_warn(&format!(
                    "core.hooksPath is {v:?}: git will not run mobhook's dispatchers. Run \"mobhook update\" to switch back."
                ));
                return Ok(());
            }
            Some(v) => {
                let file = dirs.previous_hooks_path_file();
                fs::create_dir_all(dirs.state_dir())?;
                let mut tmp = tempfile::NamedTempFile::new_in(dirs.state_dir())?;
                tmp.write_all(v.as_bytes())?;
                tmp.persist(&file)
                    .with_context(|| format!("Failed to write {}", file.display()))?;
                self.git_config_set(None)?;
                self.log_warn(&format!(
                    "core.hooksPath was {v:?}; mobhook unset it so git runs its verified dispatchers. The previous value is saved and restored by \"mobhook remove\"."
                ));
            }
            None => {}
        }

        if self.effective_hooks_dir()? != hooks_canon {
            let target = hooks_canon
                .to_str()
                .context("Git directory path is not valid UTF-8")?
                .to_string();
            fs::create_dir_all(dirs.state_dir())?;
            fs::write(dirs.hooks_path_override_file(), "")?;
            self.git_config_set(Some(&target))?;
            self.log_warn(&format!(
                "A global/system core.hooksPath overrides .git/hooks; mobhook set a local core.hooksPath={target}. If you move this repository, run any mobhook command to repair it."
            ));
        }
        Ok(())
    }

    /// Write a dispatcher for each configured hook type into git's hooks dir,
    /// backing up any existing non-mobhook hook file, and remove dispatchers
    /// (restoring backups) for hook types no longer configured.
    /// With an untrusted `config` (`trusted == false`) dispatchers are only
    /// added where no hook file exists yet (they refuse until trusted, so a
    /// fresh clone is gated from its first push); nothing is removed and no
    /// user hook is moved.
    fn install_dispatchers(
        &self,
        dirs: &GitDirs,
        config: &MobhookConfig,
        trusted: bool,
    ) -> Result<()> {
        let dir = dirs.hooks_dir();
        ensure_real_dir(&dir)?;
        let backups = dirs.backup_hooks_dir();
        let configured: BTreeSet<&str> = config
            .hooks
            .iter()
            .filter(|(_, h)| !h.order.is_empty())
            .map(|(t, _)| t.as_str())
            .collect();
        let bin = trust::stable_binary_path(&dirs.repo_roots());
        if bin.is_none() && !configured.is_empty() {
            anyhow::bail!(
                "mobhook is running from inside this repository ({}): a branch could replace it. Install mobhook outside the repository and run it from there.",
                std::env::current_exe()
                    .map(|p| p.display().to_string())
                    .unwrap_or_default()
            );
        }

        for hook_type in crate::core::validate::SUPPORTED_HOOK_TYPES {
            let path = dir.join(hook_type);
            let meta = fs::symlink_metadata(&path).ok();
            let ours = meta.as_ref().is_some_and(|m| m.file_type().is_file())
                && fs::read(&path).is_ok_and(|c| is_dispatcher(&c));
            if configured.contains(hook_type) {
                if meta.is_some() && !ours && !trusted {
                    self.log_warn(&format!(
                        ".git/hooks/{hook_type} is not a mobhook dispatcher; it is left in place until you trust mobhook.yaml (\"mobhook trust\")"
                    ));
                    continue;
                }
                if meta.is_some() && !ours {
                    let backup = backups.join(hook_type);
                    if fs::symlink_metadata(&backup).is_ok() {
                        anyhow::bail!(
                            "{} exists and a backup of an earlier hook is already at {}; move one of them away and retry",
                            path.display(),
                            backup.display()
                        );
                    }
                    ensure_real_dir(&backups)?;
                    fs::rename(&path, &backup)
                        .with_context(|| format!("Failed to back up {}", path.display()))?;
                    self.log_warn(&format!(
                        "Moved your existing .git/hooks/{hook_type} to {} (it no longer runs; \"mobhook remove\" restores it)",
                        backup.display()
                    ));
                }
                let script = dispatcher_script(hook_type, bin.as_deref());
                let current = fs::read(&path).ok();
                if current.as_deref() != Some(script.as_bytes()) {
                    write_atomic(&dir, hook_type, script.as_bytes(), true)?;
                    self.log_success(&format!("Installed dispatcher .git/hooks/{hook_type}"));
                }
            } else if ours && trusted {
                fs::remove_file(&path)?;
                let backup = backups.join(hook_type);
                if fs::symlink_metadata(&backup).is_ok() {
                    fs::rename(&backup, &path)?;
                }
            }
        }
        Ok(())
    }

    fn restore_hooks_path(&self, dirs: &GitDirs) -> Result<()> {
        if let Some(v) = self.local_hooks_path()? {
            if self.is_ours(dirs, &v) {
                self.git_config_set(None)?;
            } else {
                self.log_warn(&format!(
                    "core.hooksPath is {v:?}, which mobhook does not manage -- leaving it unchanged"
                ));
                return Ok(());
            }
        }
        let previous = fs::read_to_string(dirs.previous_hooks_path_file())
            .ok()
            .map(|s| s.trim_end_matches('\n').to_string())
            .filter(|s| !s.is_empty());
        if let Some(prev) = previous {
            self.git_config_set(Some(&prev))?;
            self.log_success(&format!("Restored core.hooksPath to {prev}"));
        }
        Ok(())
    }

    fn ensure_gitignore_entry(&self, entry: &str) -> Result<()> {
        let gitignore = self.project_root.join(".gitignore");
        if gitignore.exists() {
            let content = fs::read_to_string(&gitignore)?;
            if content.lines().any(|l| l.trim() == entry) {
                return Ok(());
            }
            let prefix = if !content.is_empty() && !content.ends_with('\n') {
                "\n"
            } else {
                ""
            };
            let mut f = fs::OpenOptions::new().append(true).open(&gitignore)?;
            writeln!(f, "{}{}", prefix, entry)?;
        } else {
            fs::write(&gitignore, format!("{}\n", entry))?;
        }
        Ok(())
    }

    fn remove_gitignore_entry(&self, entry: &str) -> Result<()> {
        let gitignore = self.project_root.join(".gitignore");
        if !gitignore.exists() {
            return Ok(());
        }
        let content = fs::read_to_string(&gitignore)?;
        let filtered: Vec<&str> = content.lines().filter(|l| l.trim() != entry).collect();
        if filtered.len() < content.lines().count() {
            fs::write(&gitignore, format!("{}\n", filtered.join("\n")))?;
        }
        Ok(())
    }
}

/// `dir/name`, or `dir/name.N` for the first N that does not exist yet.
fn free_name(dir: &Path, name: &str) -> PathBuf {
    let first = dir.join(name);
    if fs::symlink_metadata(&first).is_err() {
        return first;
    }
    (1..)
        .map(|n| dir.join(format!("{name}.{n}")))
        .find(|p| fs::symlink_metadata(p).is_err())
        .unwrap_or(first)
}

/// Values of core.hooksPath that mobhook itself has set: the legacy
/// in-repo `.mobhook` and a dispatcher dir (possibly from a moved checkout).
pub fn is_mobhook_hooks_path(value: &str) -> bool {
    matches!(
        value,
        ".mobhook" | "./.mobhook" | ".mobhook/" | "./.mobhook/"
    ) || (value.ends_with("/mobhook/hooks") && value.contains("/.git/"))
}

/// Single-quote a value for bash; embedded quotes become '\''.
fn sh_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

/// Copy a tree from .mobhook/ into the build dir. Symlinks are refused at any
/// depth (they can point outside the project and can never be trusted);
/// sockets, FIFOs and device nodes are refused too.
fn copy_tree(src: &Path, dst: &Path, rel: &str, depth: usize) -> Result<()> {
    if depth > MAX_COPY_DEPTH {
        anyhow::bail!("Directory nesting too deep at {rel}");
    }
    let file_type = fs::symlink_metadata(src)
        .with_context(|| format!("Failed to read {rel}"))?
        .file_type();
    if file_type.is_symlink() {
        anyhow::bail!(
            "Refusing {rel}: symlinks are not allowed in .mobhook/ (replace it with a regular file or directory)"
        );
    } else if file_type.is_dir() {
        fs::create_dir(dst).with_context(|| format!("Failed to copy {rel}"))?;
        let mut entries: Vec<_> = fs::read_dir(src)?.collect::<std::io::Result<_>>()?;
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            let os_name = entry.file_name();
            let name = os_name
                .to_str()
                .with_context(|| format!("Unsupported file name in {rel}: {os_name:?}"))?;
            copy_tree(
                &entry.path(),
                &dst.join(name),
                &format!("{rel}/{name}"),
                depth + 1,
            )?;
        }
    } else if file_type.is_file() {
        fs::copy(src, dst).with_context(|| format!("Failed to copy {rel}"))?;
    } else {
        anyhow::bail!("Refusing {rel}: special files are not allowed in .mobhook/");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sh_quote_neutralises_quotes() {
        assert_eq!(sh_quote("security"), "'security'");
        assert_eq!(sh_quote("a'b"), "'a'\\''b'");
        assert_eq!(sh_quote("$(id)"), "'$(id)'");
    }

    #[test]
    fn copy_refuses_symlinks_at_any_depth() {
        let tmp = tempfile::TempDir::new().unwrap();
        let outside = tmp.path().join("outside.txt");
        fs::write(&outside, "do not copy me").unwrap();

        let src = tmp.path().join("src");
        fs::create_dir_all(src.join("sub")).unwrap();
        fs::write(src.join("script.sh"), "#!/bin/bash\n").unwrap();
        std::os::unix::fs::symlink(&outside, src.join("sub").join("leak")).unwrap();

        let err = copy_tree(&src, &tmp.path().join("dst"), ".mobhook/x", 0).unwrap_err();
        assert!(
            err.to_string().contains("symlinks are not allowed"),
            "{err}"
        );
        assert!(!tmp.path().join("dst/sub/leak").exists());

        let linked_dir = tmp.path().join("linked");
        std::os::unix::fs::symlink(&src, &linked_dir).unwrap();
        let err = copy_tree(&linked_dir, &tmp.path().join("dst2"), ".mobhook/y", 0).unwrap_err();
        assert!(
            err.to_string().contains("symlinks are not allowed"),
            "{err}"
        );
    }

    #[test]
    fn copy_caps_depth() {
        let tmp = tempfile::TempDir::new().unwrap();
        let mut deep = tmp.path().join("src");
        for i in 0..=MAX_COPY_DEPTH + 1 {
            deep = deep.join(format!("d{i}"));
        }
        fs::create_dir_all(&deep).unwrap();
        let err = copy_tree(&tmp.path().join("src"), &tmp.path().join("dst"), "x", 0).unwrap_err();
        assert!(err.to_string().contains("too deep"));
    }

    #[test]
    fn mobhook_hooks_path_values() {
        assert!(is_mobhook_hooks_path(".mobhook"));
        assert!(is_mobhook_hooks_path("/repo/.git/mobhook/hooks"));
        assert!(!is_mobhook_hooks_path(".husky"));
        assert!(!is_mobhook_hooks_path("/custom/hooks"));
    }
}
