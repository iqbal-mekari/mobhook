use anyhow::{Context, Result};
use std::collections::HashMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use super::validate::ensure_path_component;

/// How a tool should be installed.
#[derive(Debug, Clone, PartialEq)]
pub enum InstallMethod {
    Download {
        repo: &'static str,
        binary_name: &'static str,
    },
    Pipx,
    System {
        hint: &'static str,
    },
}

/// A tool required by a preset.
#[derive(Debug, Clone)]
pub struct Tool {
    pub name: &'static str,
    pub install: InstallMethod,
}

/// A file belonging to a preset.
#[derive(Debug, Clone)]
pub struct PresetFile {
    pub relative_path: String,
    pub content: &'static [u8],
}

/// Trait implemented by each built-in preset.
pub trait Preset {
    fn name(&self) -> &str;
    fn files(&self) -> Vec<PresetFile>;
    fn required_tools(&self) -> Vec<Tool>;

    /// Install into `hooks_dir/<name>` following the preset file contract
    /// (see `install_preset_files`).
    fn install(&self, hooks_dir: &Path) -> Result<PathBuf> {
        let dest = hooks_dir.join(self.name());
        install_files(self.name(), &self.files(), &dest, None, false)?;
        Ok(dest)
    }
}

/// Which preset files mobhook (re)wrote, relative to the preset directory.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct InstallReport {
    /// Written from the bundle compiled into mobhook.
    pub bundled: Vec<String>,
    /// Written from synced remote rules.
    pub remote: Vec<String>,
    /// Existing scripts left untouched (remote rules not available offline).
    pub kept: Vec<String>,
}

/// Preset file contract:
/// - executable files (`*.sh`) are always rewritten, from the remote rules
///   when they provide the file, otherwise from the bundle. With
///   `keep_existing_scripts` (remote configured but not available offline), an
///   existing script is left as-is instead of being replaced by the bundle.
/// - every other file (gitleaks.toml, .mobsf, ...) is project-owned: written
///   only when missing, never overwritten.
///
/// Files are written via a temp file + rename inside `preset_dir`, so a
/// symlink planted at a file path is replaced, never written through, and a
/// symlinked preset directory is refused.
pub fn install_preset_files(
    preset: &dyn Preset,
    preset_dir: &Path,
    remote_files: Option<&HashMap<String, PathBuf>>,
    keep_existing_scripts: bool,
) -> Result<InstallReport> {
    install_files(
        preset.name(),
        &preset.files(),
        preset_dir,
        remote_files,
        keep_existing_scripts,
    )
}

fn install_files(
    name: &str,
    files: &[PresetFile],
    dest: &Path,
    remote_files: Option<&HashMap<String, PathBuf>>,
    keep_existing_scripts: bool,
) -> Result<InstallReport> {
    ensure_real_dir(dest)?;
    let empty = HashMap::new();
    let remote_files = remote_files.unwrap_or(&empty);
    let mut report = InstallReport::default();

    for file in files {
        ensure_path_component("preset file", &file.relative_path)?;
        let rel = file.relative_path.as_str();
        let target = dest.join(rel);
        let exists = existing_regular_file(&target)?;
        let remote_src = remote_files.get(&format!("{name}/{rel}"));
        let is_script = rel.ends_with(".sh");

        if is_script {
            if let Some(src) = remote_src {
                write_atomic(dest, rel, &read_remote_file(src)?, true)?;
                report.remote.push(rel.to_string());
            } else if keep_existing_scripts && exists {
                report.kept.push(rel.to_string());
            } else {
                write_atomic(dest, rel, file.content, true)?;
                report.bundled.push(rel.to_string());
            }
        } else if !exists {
            if let Some(src) = remote_src {
                write_atomic(dest, rel, &read_remote_file(src)?, false)?;
                report.remote.push(rel.to_string());
            } else {
                write_atomic(dest, rel, file.content, false)?;
                report.bundled.push(rel.to_string());
            }
        }
    }

    // Remote-only files not in the bundled set (same contract).
    let bundled_names: Vec<&str> = files.iter().map(|f| f.relative_path.as_str()).collect();
    let prefix = format!("{name}/");
    let mut extra: Vec<(&String, &PathBuf)> = remote_files
        .iter()
        .filter(|(k, _)| k.starts_with(&prefix))
        .collect();
    extra.sort();
    for (key, remote_path) in extra {
        let filename = &key[prefix.len()..];
        if filename.contains('/') || bundled_names.contains(&filename) {
            continue;
        }
        ensure_path_component("remote preset file", filename)?;
        let is_script = filename.ends_with(".sh");
        if is_script || !existing_regular_file(&dest.join(filename))? {
            write_atomic(dest, filename, &read_remote_file(remote_path)?, is_script)?;
            report.remote.push(filename.to_string());
        }
    }

    Ok(report)
}

/// Install a preset with optional remote file overrides.
pub fn install_preset_with_overrides(
    preset: &dyn Preset,
    hooks_dir: &Path,
    remote_files: &HashMap<String, PathBuf>,
) -> Result<PathBuf> {
    let dest = hooks_dir.join(preset.name());
    install_preset_files(preset, &dest, Some(remote_files), false)?;
    Ok(dest)
}

/// Create `dir` if missing; refuse a symlink or a non-directory.
pub fn ensure_real_dir(dir: &Path) -> Result<()> {
    match fs::symlink_metadata(dir) {
        Ok(m) if m.file_type().is_symlink() => {
            anyhow::bail!("Refusing to use {}: it is a symlink", dir.display())
        }
        Ok(m) if m.is_dir() => Ok(()),
        Ok(_) => anyhow::bail!("Refusing to use {}: not a directory", dir.display()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(dir).with_context(|| format!("Failed to create {}", dir.display()))
        }
        Err(e) => Err(e).with_context(|| format!("Failed to read {}", dir.display())),
    }
}

/// True if `path` is a regular file, false if missing. Symlinks and other
/// file types are refused.
fn existing_regular_file(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_file() => Ok(true),
        Ok(_) => anyhow::bail!(
            "Refusing to write {}: it exists and is not a regular file",
            path.display()
        ),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e).with_context(|| format!("Failed to read {}", path.display())),
    }
}

/// Write `dir/name` via a temp file in `dir` and rename, so the final path is
/// never followed if it is a symlink. Mode is 0755 for scripts, 0644 otherwise.
pub fn write_atomic(dir: &Path, name: &str, data: &[u8], exec: bool) -> Result<()> {
    use std::io::Write;
    ensure_path_component("file name", name)?;
    let mut tmp = tempfile::NamedTempFile::new_in(dir)
        .with_context(|| format!("Failed to create temp file in {}", dir.display()))?;
    tmp.write_all(data)?;
    tmp.as_file()
        .set_permissions(fs::Permissions::from_mode(if exec { 0o755 } else { 0o644 }))?;
    let dest = dir.join(name);
    tmp.persist(&dest)
        .with_context(|| format!("Failed to write {}", dest.display()))?;
    Ok(())
}

/// Read a synced remote file. Anything but a regular file (e.g. a symlink to a
/// local secret) is refused so it can never end up in the committed .mobhook/.
fn read_remote_file(src: &Path) -> Result<Vec<u8>> {
    let meta = fs::symlink_metadata(src)
        .with_context(|| format!("Failed to read remote file {}", src.display()))?;
    if !meta.file_type().is_file() {
        anyhow::bail!(
            "Refusing to install remote file {}: not a regular file",
            src.display()
        );
    }
    fs::read(src).with_context(|| format!("Failed to read {}", src.display()))
}
