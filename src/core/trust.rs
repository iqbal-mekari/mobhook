//! Trust model for the hooks committed in `.mobhook/`.
//!
//! `.mobhook/` is tracked, so any branch can change the code that runs as a git
//! hook. mobhook therefore never points `core.hooksPath` at `.mobhook/`.
//! Instead it points at an untracked dispatcher directory inside the git common
//! dir (`<git-common-dir>/mobhook/hooks`). Every dispatcher is fixed content
//! written by mobhook and runs `mobhook hook-run <type>`, which hashes the
//! current `.mobhook/` tree and compares it with the trusted manifest stored in
//! the per-worktree git dir (`<git-dir>/mobhook/trusted.manifest`). Only an
//! exact match runs `.mobhook/<type>`; anything else fails closed until the
//! user reviews the changed paths and runs `mobhook trust`.
//!
//! Scope: only files under `.mobhook/` are covered. A step script that calls
//! other files in the repository (e.g. `./scripts/lint.sh`) runs whatever the
//! current branch contains.

use anyhow::{Context, Result};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

pub const HOOKS_DIR_NAME: &str = ".mobhook";
const MANIFEST_HEADER: &str = "# mobhook trusted manifest v1";
const MAX_DEPTH: usize = 32;
const MAX_FILES: usize = 10_000;

/// One regular file in `.mobhook/`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub exec: bool,
    pub sha256: String,
}

pub type Manifest = BTreeMap<String, Entry>;

/// The current `.mobhook/` tree: hashable files plus anything that can never be
/// trusted (symlinks, special files, unprintable names).
#[derive(Debug, Default)]
pub struct Tree {
    pub entries: Manifest,
    pub untrusted: Vec<(String, &'static str)>,
}

/// Paths that differ between the trusted manifest and the current tree.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Diff {
    pub added: Vec<String>,
    pub changed: Vec<String>,
    pub removed: Vec<String>,
}

impl Diff {
    pub fn is_empty(&self) -> bool {
        self.added.is_empty() && self.changed.is_empty() && self.removed.is_empty()
    }

    /// One line per path, e.g. `  changed: .mobhook/security/script.sh`.
    pub fn lines(&self) -> Vec<String> {
        let mut out = Vec::new();
        for p in &self.added {
            out.push(format!("  added:   {p}"));
        }
        for p in &self.changed {
            out.push(format!("  changed: {p}"));
        }
        for p in &self.removed {
            out.push(format!("  removed: {p}"));
        }
        out
    }
}

pub fn diff(trusted: &Manifest, current: &Manifest) -> Diff {
    let mut d = Diff::default();
    for (path, entry) in current {
        match trusted.get(path) {
            None => d.added.push(path.clone()),
            Some(t) if t != entry => d.changed.push(path.clone()),
            Some(_) => {}
        }
    }
    for path in trusted.keys() {
        if !current.contains_key(path) {
            d.removed.push(path.clone());
        }
    }
    d
}

/// Hash every regular file under `<project_root>/.mobhook` without following
/// symlinks.
pub fn scan(project_root: &Path) -> Result<Tree> {
    let mut tree = Tree::default();
    let root = project_root.join(HOOKS_DIR_NAME);
    match fs::symlink_metadata(&root) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(tree),
        Err(e) => return Err(e).with_context(|| format!("Failed to read {}", root.display())),
        Ok(m) if m.file_type().is_symlink() => {
            tree.untrusted.push((HOOKS_DIR_NAME.to_string(), "symlink"));
            return Ok(tree);
        }
        Ok(m) if !m.is_dir() => {
            tree.untrusted
                .push((HOOKS_DIR_NAME.to_string(), "not a directory"));
            return Ok(tree);
        }
        Ok(_) => {}
    }
    scan_dir(&root, HOOKS_DIR_NAME, 0, &mut tree)?;
    Ok(tree)
}

fn scan_dir(dir: &Path, rel: &str, depth: usize, tree: &mut Tree) -> Result<()> {
    if depth > MAX_DEPTH {
        anyhow::bail!("{rel}: nested deeper than {MAX_DEPTH} levels");
    }
    let mut names: Vec<_> = fs::read_dir(dir)
        .with_context(|| format!("Failed to read {}", dir.display()))?
        .collect::<std::io::Result<Vec<_>>>()?;
    names.sort_by_key(|e| e.file_name());
    for entry in names {
        let os_name = entry.file_name();
        let path = entry.path();
        let Some(name) = os_name
            .to_str()
            .filter(|n| !n.chars().any(char::is_control))
        else {
            tree.untrusted.push((
                format!("{rel}/{}", os_name.to_string_lossy().escape_debug()),
                "unprintable name",
            ));
            continue;
        };
        let child = format!("{rel}/{name}");
        let ft = entry.file_type()?;
        if ft.is_symlink() {
            tree.untrusted.push((child, "symlink"));
        } else if ft.is_dir() {
            scan_dir(&path, &child, depth + 1, tree)?;
        } else if ft.is_file() {
            if tree.entries.len() >= MAX_FILES {
                anyhow::bail!("{HOOKS_DIR_NAME}/ has more than {MAX_FILES} files");
            }
            let meta = fs::symlink_metadata(&path)?;
            let bytes = fs::read(&path).with_context(|| format!("Failed to read {child}"))?;
            tree.entries.insert(
                child,
                Entry {
                    exec: meta.permissions().mode() & 0o100 != 0,
                    sha256: hex_sha256(&bytes),
                },
            );
        } else {
            tree.untrusted.push((child, "special file"));
        }
    }
    Ok(())
}

pub fn hex_sha256(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

pub fn load(path: &Path) -> Result<Option<Manifest>> {
    let content = match fs::read_to_string(path) {
        Ok(c) => c,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("Failed to read {}", path.display())),
    };
    let mut lines = content.lines();
    if lines.next() != Some(MANIFEST_HEADER) {
        anyhow::bail!(
            "{} is not a mobhook trust manifest; run \"mobhook trust\" to recreate it",
            path.display()
        );
    }
    let mut manifest = Manifest::new();
    for line in lines {
        let mut parts = line.splitn(3, ' ');
        let (Some(mode), Some(sha), Some(p)) = (parts.next(), parts.next(), parts.next()) else {
            anyhow::bail!("Malformed line in {}", path.display());
        };
        if !matches!(mode, "x" | "-") || sha.len() != 64 {
            anyhow::bail!("Malformed line in {}", path.display());
        }
        manifest.insert(
            p.to_string(),
            Entry {
                exec: mode == "x",
                sha256: sha.to_string(),
            },
        );
    }
    Ok(Some(manifest))
}

/// Write the manifest atomically, readable only by the user.
pub fn save(path: &Path, manifest: &Manifest) -> Result<()> {
    let dir = path.parent().context("Manifest path has no parent")?;
    fs::create_dir_all(dir).with_context(|| format!("Failed to create {}", dir.display()))?;
    let mut body = String::from(MANIFEST_HEADER);
    body.push('\n');
    for (p, e) in manifest {
        body.push_str(&format!(
            "{} {} {p}\n",
            if e.exec { "x" } else { "-" },
            e.sha256
        ));
    }
    let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
    tmp.write_all(body.as_bytes())?;
    tmp.as_file()
        .set_permissions(fs::Permissions::from_mode(0o600))?;
    tmp.persist(path)
        .with_context(|| format!("Failed to write {}", path.display()))?;
    Ok(())
}

/// Absolute per-worktree git dir and shared common dir.
#[derive(Debug, Clone)]
pub struct GitDirs {
    pub git_dir: PathBuf,
    pub common_dir: PathBuf,
}

impl GitDirs {
    pub fn locate(project_root: &Path) -> Result<Self> {
        let out = Command::new("git")
            .arg("-C")
            .arg(project_root)
            .args(["rev-parse", "--absolute-git-dir", "--git-common-dir"])
            .output()
            .context("Failed to run git rev-parse")?;
        if !out.status.success() {
            anyhow::bail!(
                "Not a git repository: {} ({})",
                project_root.display(),
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        let text = String::from_utf8(out.stdout).context("git dir is not valid UTF-8")?;
        let mut lines = text.lines();
        let git_dir = PathBuf::from(lines.next().context("git rev-parse gave no git dir")?);
        let common = PathBuf::from(lines.next().context("git rev-parse gave no common dir")?);
        // --git-common-dir may be relative to the directory git ran in.
        let common = if common.is_absolute() {
            common
        } else {
            project_root.join(common)
        };
        Ok(Self {
            git_dir: git_dir.canonicalize().unwrap_or(git_dir),
            common_dir: common.canonicalize().unwrap_or(common),
        })
    }

    pub fn manifest_path(&self) -> PathBuf {
        self.git_dir.join("mobhook").join("trusted.manifest")
    }

    pub fn dispatcher_dir(&self) -> PathBuf {
        self.common_dir.join("mobhook").join("hooks")
    }

    pub fn previous_hooks_path_file(&self) -> PathBuf {
        self.common_dir.join("mobhook").join("previous-hookspath")
    }
}

/// Fixed dispatcher content. `hook_type` comes from the allowlist in
/// validate::SUPPORTED_HOOK_TYPES, so it is a plain word.
pub fn dispatcher_script(hook_type: &str) -> String {
    format!(
        r#"#!/bin/sh
# mobhook dispatcher for {hook_type} -- written by mobhook, not tracked by git.
# Runs .mobhook/{hook_type} only if .mobhook/ matches the trusted manifest.
if [ "${{MOBHOOK:-}}" = "0" ]; then
  echo "mobhook: MOBHOOK=0, skipping {hook_type} hook" >&2
  exit 0
fi
if ! command -v mobhook >/dev/null 2>&1; then
  echo "mobhook: 'mobhook' is not on PATH, refusing to run the {hook_type} hook unverified." >&2
  echo "mobhook: install mobhook (see https://github.com/iqbal-mekari/mobhook) or set MOBHOOK=0 to skip hooks." >&2
  exit 1
fi
exec mobhook hook-run {hook_type} "$@"
"#
    )
}

/// How `record` treats an existing (or missing) manifest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordMode {
    /// First setup or migration from `core.hooksPath=.mobhook`: the hooks
    /// already ran unverified, so the current tree becomes the baseline.
    Bootstrap,
    /// Trust only what mobhook wrote itself; create the manifest if missing.
    Merge,
    /// Like Merge, but do nothing when no manifest exists yet.
    MergeIfExists,
}

/// Update the manifest after mobhook itself wrote `written` and deleted
/// `removed` (paths relative to the project root, e.g. `.mobhook/pre-push`).
/// Files whose content already matches the manifest keep their trust even if
/// only the exec bit changed. Returns the paths that still need
/// `mobhook trust`.
pub fn record(
    project_root: &Path,
    written: &[String],
    removed: &[String],
    mode: RecordMode,
) -> Result<Diff> {
    let dirs = GitDirs::locate(project_root)?;
    let path = dirs.manifest_path();
    let tree = scan(project_root)?;
    if !tree.untrusted.is_empty() {
        anyhow::bail!(untrusted_message(&tree.untrusted));
    }
    let old = load(&path)?;
    let mut new = match (mode, old) {
        (RecordMode::Bootstrap, None) => tree.entries.clone(),
        (RecordMode::MergeIfExists, None) => return Ok(diff(&Manifest::new(), &tree.entries)),
        (_, old) => old.unwrap_or_default(),
    };
    for p in written {
        if let Some(e) = tree.entries.get(p) {
            new.insert(p.clone(), e.clone());
        }
    }
    for p in removed {
        if !tree.entries.contains_key(p) {
            new.remove(p);
        }
    }
    for (p, e) in &tree.entries {
        if let Some(t) = new.get_mut(p) {
            if t.sha256 == e.sha256 {
                t.exec = e.exec;
            }
        }
    }
    save(&path, &new)?;
    Ok(diff(&new, &tree.entries))
}

pub fn untrusted_message(untrusted: &[(String, &'static str)]) -> String {
    let mut msg = String::from(
        "These entries in .mobhook/ can never be trusted (only regular files are allowed):",
    );
    for (p, why) in untrusted {
        msg.push_str(&format!("\n  {p} ({why})"));
    }
    msg
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(exec: bool, sha: char) -> Entry {
        Entry {
            exec,
            sha256: sha.to_string().repeat(64),
        }
    }

    #[test]
    fn diff_reports_added_changed_removed() {
        let mut a = Manifest::new();
        a.insert(".mobhook/a".into(), entry(true, 'a'));
        a.insert(".mobhook/b".into(), entry(true, 'b'));
        let mut b = Manifest::new();
        b.insert(".mobhook/a".into(), entry(false, 'a'));
        b.insert(".mobhook/c".into(), entry(true, 'c'));
        let d = diff(&a, &b);
        assert_eq!(d.added, vec![".mobhook/c"]);
        assert_eq!(d.changed, vec![".mobhook/a"]);
        assert_eq!(d.removed, vec![".mobhook/b"]);
    }

    #[test]
    fn manifest_round_trips_paths_with_spaces() {
        let tmp = tempfile::TempDir::new().unwrap();
        let path = tmp.path().join("m/trusted.manifest");
        let mut m = Manifest::new();
        m.insert(".mobhook/a b/script.sh".into(), entry(true, 'f'));
        m.insert(".mobhook/x".into(), entry(false, '0'));
        save(&path, &m).unwrap();
        assert_eq!(load(&path).unwrap().unwrap(), m);
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    #[test]
    fn scan_flags_symlinks_and_hashes_files() {
        let tmp = tempfile::TempDir::new().unwrap();
        let root = tmp.path();
        fs::create_dir_all(root.join(".mobhook/s")).unwrap();
        fs::write(root.join(".mobhook/s/script.sh"), "echo hi").unwrap();
        std::os::unix::fs::symlink("/etc/hosts", root.join(".mobhook/s/link")).unwrap();
        let tree = scan(root).unwrap();
        assert_eq!(tree.entries.len(), 1);
        assert_eq!(
            tree.entries[".mobhook/s/script.sh"].sha256,
            hex_sha256(b"echo hi")
        );
        assert_eq!(
            tree.untrusted,
            vec![(".mobhook/s/link".to_string(), "symlink")]
        );
    }

    #[test]
    fn dispatcher_is_valid_sh() {
        let out = Command::new("sh")
            .arg("-n")
            .arg("-c")
            .arg(dispatcher_script("pre-push"))
            .output()
            .unwrap();
        assert!(out.status.success());
    }
}
