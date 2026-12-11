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
use super::trust::{self, dispatcher_script, Diff, GitDirs, RecordMode, HOOKS_DIR_NAME};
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
}

/// Result of `apply`: the regeneration plus the paths still awaiting `mobhook trust`.
pub struct Applied {
    pub report: RunReport,
    pub pending: Diff,
    pub bootstrapped: bool,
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

    /// One-time git setup: point core.hooksPath at the dispatchers and update .gitignore.
    pub fn setup(&self) -> Result<()> {
        self.validate_git_repo()?;
        self.set_hooks_path()?;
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
            report
                .from_remote
                .extend(r.remote.iter().map(|f| format!("{prefix}{f}")));
            report
                .kept
                .extend(r.kept.iter().map(|f| format!("{prefix}{f}")));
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

    /// Point core.hooksPath at the dispatchers and write one per configured hook type.
    pub fn activate(&self, config: &MobhookConfig) -> Result<()> {
        self.set_hooks_path()?;
        self.write_dispatchers(config)
    }

    /// True when core.hooksPath already points at this repository's dispatchers.
    pub fn uses_dispatchers(&self) -> Result<bool> {
        let dirs = GitDirs::locate(&self.project_root)?;
        let target = dirs.dispatcher_dir();
        Ok(self
            .local_hooks_path()?
            .is_some_and(|v| Path::new(&v) == target))
    }

    /// Regenerate, activate the dispatchers and record what mobhook wrote as
    /// trusted. Content mobhook did not write (custom steps, remote rules)
    /// stays untrusted until `mobhook trust`, except on first setup or when
    /// migrating from `core.hooksPath=.mobhook`, where hooks already ran
    /// unverified and the current tree becomes the baseline.
    pub fn apply(
        &self,
        config: &MobhookConfig,
        presets: &[Box<dyn Preset>],
        source: &PresetSource,
    ) -> Result<Applied> {
        let bootstrapped = !self.uses_dispatchers()?;
        let report = self.run_with(config, presets, source)?;
        self.activate(config)?;
        let mode = if bootstrapped {
            RecordMode::Bootstrap
        } else {
            RecordMode::Merge
        };
        let pending = trust::record(&self.project_root, &report.written, &report.removed, mode)?;
        Ok(Applied {
            report,
            pending,
            bootstrapped,
        })
    }

    /// Remove .mobhook/, the dispatchers and the trust manifest, and restore
    /// the core.hooksPath that was set before mobhook (if any).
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

        self.unset_hooks_path()?;

        let dirs = GitDirs::locate(&self.project_root)?;
        let dispatchers = dirs.dispatcher_dir();
        if dispatchers.exists() {
            fs::remove_dir_all(&dispatchers)
                .with_context(|| format!("Failed to remove {}", dispatchers.display()))?;
        }
        for file in [dirs.previous_hooks_path_file(), dirs.manifest_path()] {
            if file.exists() {
                fs::remove_file(&file)
                    .with_context(|| format!("Failed to remove {}", file.display()))?;
            }
        }
        for dir in [
            dirs.common_dir.join("mobhook"),
            dirs.git_dir.join("mobhook"),
        ] {
            fs::remove_dir(dir).ok();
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
                String::from_utf8_lossy(&out.stdout).trim().to_string(),
            )),
            Some(1) => Ok(None),
            _ => anyhow::bail!(
                "git config --get core.hooksPath failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ),
        }
    }

    fn set_hooks_path(&self) -> Result<()> {
        let dirs = GitDirs::locate(&self.project_root)?;
        let target = dirs.dispatcher_dir();
        ensure_real_dir(&target)?;
        let target_str = target
            .to_str()
            .context("Git directory path is not valid UTF-8")?
            .to_string();

        match self.local_hooks_path()? {
            Some(v) if v == target_str => return Ok(()),
            Some(v) if is_mobhook_hooks_path(&v) => {
                self.log_info(&format!(
                    "Migrating core.hooksPath from {v} to mobhook's verified dispatchers"
                ));
            }
            Some(v) => {
                self.log_warn(&format!(
                    "core.hooksPath was {v:?}; mobhook replaces it. The previous value is saved and restored by \"mobhook remove\"."
                ));
                let file = dirs.previous_hooks_path_file();
                let mut tmp = tempfile::NamedTempFile::new_in(file.parent().unwrap())?;
                tmp.write_all(v.as_bytes())?;
                tmp.persist(&file)
                    .with_context(|| format!("Failed to write {}", file.display()))?;
            }
            None => {}
        }

        let out = self.git(&["config", "--local", "core.hooksPath", &target_str])?;
        if !out.status.success() {
            anyhow::bail!(
                "Failed to set core.hooksPath: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        self.log_success(&format!("Set core.hooksPath to {target_str}"));
        Ok(())
    }

    fn write_dispatchers(&self, config: &MobhookConfig) -> Result<()> {
        let dirs = GitDirs::locate(&self.project_root)?;
        let dir = dirs.dispatcher_dir();
        ensure_real_dir(&dir)?;
        let configured: BTreeSet<&str> = config
            .hooks
            .iter()
            .filter(|(_, h)| !h.order.is_empty())
            .map(|(t, _)| t.as_str())
            .collect();
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            let name = entry.file_name();
            if !configured.contains(name.to_str().unwrap_or("")) {
                let p = entry.path();
                if entry.file_type()?.is_dir() {
                    fs::remove_dir_all(&p)?;
                } else {
                    fs::remove_file(&p)?;
                }
            }
        }
        for hook_type in configured {
            if !is_supported_hook_type(hook_type) {
                anyhow::bail!("Unsupported hook type {hook_type:?}");
            }
            write_atomic(
                &dir,
                hook_type,
                dispatcher_script(hook_type).as_bytes(),
                true,
            )?;
        }
        Ok(())
    }

    fn unset_hooks_path(&self) -> Result<()> {
        let current = match self.local_hooks_path()? {
            Some(v) => v,
            None => return Ok(()),
        };
        let dirs = GitDirs::locate(&self.project_root)?;
        let ours = Path::new(&current) == dirs.dispatcher_dir() || is_mobhook_hooks_path(&current);
        if !ours {
            self.log_warn(&format!(
                "core.hooksPath is {current:?}, which mobhook does not manage -- leaving it unchanged"
            ));
            return Ok(());
        }
        let previous = fs::read_to_string(dirs.previous_hooks_path_file())
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let out = match &previous {
            Some(prev) => self.git(&["config", "--local", "core.hooksPath", prev])?,
            None => self.git(&["config", "--local", "--unset", "core.hooksPath"])?,
        };
        if !out.status.success() {
            anyhow::bail!(
                "Failed to restore core.hooksPath: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        match previous {
            Some(prev) => self.log_success(&format!("Restored core.hooksPath to {prev}")),
            None => self.log_success("Restored default git hooks path"),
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
