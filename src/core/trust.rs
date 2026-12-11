//! Trust model for the hooks committed in `.mobhook/`.
//!
//! `.mobhook/` is tracked, so any branch can change the code that runs as a git
//! hook. mobhook therefore installs small dispatchers into git's own hooks
//! directory (`<git-common-dir>/hooks`, untracked, shared by linked worktrees
//! and unaffected by moving the checkout) and leaves `core.hooksPath` unset.
//! A dispatcher is fixed content written by mobhook; it runs
//! `mobhook hook-run <type>`, which copies `.mobhook/` into a private directory
//! while hashing it, and runs the copy only when the tree digest is in the
//! repository's set of trusted digests. Every state the user ever trusted
//! stays trusted, so switching between reviewed branches needs no new trust.
//!
//! `mobhook.yaml` is trusted separately (a set of content hashes): commands
//! that regenerate `.mobhook/` from it only trust their own output when the
//! config they read is already trusted.
//!
//! Scope: only files under `.mobhook/` (and `mobhook.yaml` for regeneration)
//! are covered. A step script that calls other files in the repository (e.g.
//! `./scripts/lint.sh`) runs whatever the current branch contains.

use anyhow::{Context, Result};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

pub const HOOKS_DIR_NAME: &str = ".mobhook";
pub const CONFIG_FILE: &str = "mobhook.yaml";
const MANIFEST_HEADER: &str = "# mobhook trusted manifest v1";
const MAX_DEPTH: usize = 32;
const MAX_FILES: usize = 10_000;
/// Hook files are scripts and small configs; anything larger is refused
/// (fail closed) rather than hashed or copied on every hook run.
pub const MAX_FILE_BYTES: u64 = 8 * 1024 * 1024;
pub const MAX_TREE_BYTES: u64 = 64 * 1024 * 1024;

/// Marker line that identifies a dispatcher written by mobhook.
pub const DISPATCHER_MARKER: &str = "# mobhook dispatcher";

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

/// Paths that differ between two manifests.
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
        use super::review::sanitize;
        for p in &self.added {
            out.push(format!("  added:   {}", sanitize(p)));
        }
        for p in &self.changed {
            out.push(format!("  changed: {}", sanitize(p)));
        }
        for p in &self.removed {
            out.push(format!("  removed: {}", sanitize(p)));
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
    walk(project_root, None)
}

/// Like `scan`, but also copy every file into `dest` (which must not exist)
/// and hash the bytes as they are copied: the copy is exactly what was
/// hashed, so it can be verified once and then run without a race against
/// changes in the work tree.
pub fn snapshot(project_root: &Path, dest: &Path) -> Result<Tree> {
    walk(project_root, Some(dest))
}

fn walk(project_root: &Path, copy_to: Option<&Path>) -> Result<Tree> {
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
    let dest = copy_to.map(|d| d.join(HOOKS_DIR_NAME));
    if let Some(d) = &dest {
        fs::create_dir_all(d)?;
    }
    let mut total = 0u64;
    walk_dir(
        &root,
        dest.as_deref(),
        HOOKS_DIR_NAME,
        0,
        &mut tree,
        &mut total,
    )?;
    Ok(tree)
}

fn walk_dir(
    dir: &Path,
    dest: Option<&Path>,
    rel: &str,
    depth: usize,
    tree: &mut Tree,
    total: &mut u64,
) -> Result<()> {
    if depth > MAX_DEPTH {
        anyhow::bail!("{rel}: nested deeper than {MAX_DEPTH} levels");
    }
    let mut entries: Vec<_> = fs::read_dir(dir)
        .with_context(|| format!("Failed to read {}", dir.display()))?
        .collect::<std::io::Result<Vec<_>>>()?;
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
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
            let sub = dest.map(|d| d.join(name));
            if let Some(s) = &sub {
                fs::create_dir(s)?;
            }
            walk_dir(&path, sub.as_deref(), &child, depth + 1, tree, total)?;
        } else if ft.is_file() {
            if tree.entries.len() >= MAX_FILES {
                anyhow::bail!("{HOOKS_DIR_NAME}/ has more than {MAX_FILES} files");
            }
            let (entry, size) = hash_file(&path, &child, dest.map(|d| d.join(name)).as_deref())?;
            *total += size;
            if *total > MAX_TREE_BYTES {
                anyhow::bail!(
                    "{HOOKS_DIR_NAME}/ is larger than {MAX_TREE_BYTES} bytes; refusing to verify it"
                );
            }
            tree.entries.insert(child, entry);
        } else {
            tree.untrusted.push((child, "special file"));
        }
    }
    Ok(())
}

/// Stream-hash one file (opened without following a symlink swapped in after
/// the directory listing), optionally copying it, refusing files above
/// MAX_FILE_BYTES.
fn hash_file(path: &Path, rel: &str, copy_to: Option<&Path>) -> Result<(Entry, u64)> {
    use std::os::unix::fs::OpenOptionsExt;
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc_o_nofollow())
        .open(path)
        .with_context(|| format!("Failed to open {rel}"))?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        anyhow::bail!("{rel} is not a regular file");
    }
    if meta.len() > MAX_FILE_BYTES {
        anyhow::bail!(
            "{rel} is larger than {MAX_FILE_BYTES} bytes; hook files must be small scripts or configs"
        );
    }
    let exec = meta.permissions().mode() & 0o100 != 0;
    let mut out = match copy_to {
        Some(d) => Some(
            fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(if exec { 0o700 } else { 0o600 })
                .open(d)
                .with_context(|| format!("Failed to copy {rel}"))?,
        ),
        None => None,
    };
    let mut hasher = Sha256::new();
    let mut reader = file.take(MAX_FILE_BYTES + 1);
    let mut buf = [0u8; 64 * 1024];
    let mut size = 0u64;
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        size += n as u64;
        if size > MAX_FILE_BYTES {
            anyhow::bail!("{rel} grew past {MAX_FILE_BYTES} bytes while being read");
        }
        hasher.update(&buf[..n]);
        if let Some(o) = out.as_mut() {
            o.write_all(&buf[..n])?;
        }
    }
    let sha256 = hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    Ok((Entry { exec, sha256 }, size))
}

/// O_NOFOLLOW (same value on Linux and macOS? no: resolved per target).
fn libc_o_nofollow() -> i32 {
    #[cfg(target_os = "linux")]
    {
        0o400000
    }
    #[cfg(target_os = "macos")]
    {
        0x0100
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        0
    }
}

pub fn hex_sha256(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Canonical text of a manifest; its SHA-256 is the tree digest.
pub fn manifest_text(manifest: &Manifest) -> String {
    let mut body = String::from(MANIFEST_HEADER);
    body.push('\n');
    for (p, e) in manifest {
        body.push_str(&format!(
            "{} {} {p}\n",
            if e.exec { "x" } else { "-" },
            e.sha256
        ));
    }
    body
}

pub fn tree_digest(manifest: &Manifest) -> String {
    hex_sha256(manifest_text(manifest).as_bytes())
}

pub fn parse_manifest(content: &str, what: &Path) -> Result<Manifest> {
    let mut lines = content.lines();
    if lines.next() != Some(MANIFEST_HEADER) {
        anyhow::bail!("{} is not a mobhook trust manifest", what.display());
    }
    let mut manifest = Manifest::new();
    for line in lines {
        let mut parts = line.splitn(3, ' ');
        let (Some(mode), Some(sha), Some(p)) = (parts.next(), parts.next(), parts.next()) else {
            anyhow::bail!("Malformed line in {}", what.display());
        };
        if !matches!(mode, "x" | "-") || sha.len() != 64 {
            anyhow::bail!("Malformed line in {}", what.display());
        }
        manifest.insert(
            p.to_string(),
            Entry {
                exec: mode == "x",
                sha256: sha.to_string(),
            },
        );
    }
    Ok(manifest)
}

/// Write `data` to `path` atomically, readable only by the user.
fn write_private(path: &Path, data: &[u8]) -> Result<()> {
    let dir = path.parent().context("path has no parent")?;
    fs::create_dir_all(dir).with_context(|| format!("Failed to create {}", dir.display()))?;
    let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
    tmp.write_all(data)?;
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

/// Run `git -C <dir> rev-parse <arg>` and return its single output line,
/// removing only the final newline (paths may contain any other byte).
pub fn rev_parse_path(dir: &Path, arg: &str) -> Result<PathBuf> {
    use std::os::unix::ffi::OsStringExt;
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(["rev-parse", arg])
        .output()
        .context("Failed to run git rev-parse")?;
    if !out.status.success() {
        anyhow::bail!(
            "Not a git repository: {} ({})",
            dir.display(),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    let mut bytes = out.stdout;
    if bytes.last() == Some(&b'\n') {
        bytes.pop();
    }
    if bytes.is_empty() {
        anyhow::bail!("git rev-parse {arg} returned nothing");
    }
    let path = PathBuf::from(std::ffi::OsString::from_vec(bytes));
    Ok(if path.is_absolute() {
        path
    } else {
        dir.join(path)
    })
}

impl GitDirs {
    pub fn locate(project_root: &Path) -> Result<Self> {
        // Separate calls: a path containing a newline cannot shift the output.
        let git_dir = rev_parse_path(project_root, "--absolute-git-dir")?;
        let common = rev_parse_path(project_root, "--git-common-dir")?;
        Ok(Self {
            git_dir: git_dir.canonicalize().unwrap_or(git_dir),
            common_dir: common.canonicalize().unwrap_or(common),
        })
    }

    /// git's default hooks directory, shared by all worktrees.
    pub fn hooks_dir(&self) -> PathBuf {
        self.common_dir.join("hooks")
    }

    /// mobhook's repository-wide state.
    pub fn state_dir(&self) -> PathBuf {
        self.common_dir.join("mobhook")
    }

    /// mobhook's per-worktree state.
    pub fn worktree_state_dir(&self) -> PathBuf {
        self.git_dir.join("mobhook")
    }

    pub fn backup_hooks_dir(&self) -> PathBuf {
        self.state_dir().join("backup-hooks")
    }

    pub fn previous_hooks_path_file(&self) -> PathBuf {
        self.state_dir().join("previous-hookspath")
    }

    pub fn hooks_path_override_file(&self) -> PathBuf {
        self.state_dir().join("hookspath-override")
    }

    /// Dispatcher directory used by mobhook 0.5.0-rc.1 (core.hooksPath target).
    pub fn legacy_dispatcher_dir(&self) -> PathBuf {
        self.state_dir().join("hooks")
    }

    pub fn store(&self) -> TrustStore {
        TrustStore { dirs: self.clone() }
    }
}

/// Repository-wide set of trusted `.mobhook/` tree digests and `mobhook.yaml`
/// hashes, with the content of every trusted file (for review diffs).
pub struct TrustStore {
    dirs: GitDirs,
}

impl TrustStore {
    fn root(&self) -> PathBuf {
        self.dirs.state_dir().join("trust")
    }

    /// False until something has been trusted in this repository.
    pub fn exists(&self) -> bool {
        self.root().is_dir()
    }

    fn tree_path(&self, digest: &str) -> PathBuf {
        self.root().join("trees").join(digest)
    }

    fn blob_path(&self, sha: &str) -> PathBuf {
        self.root().join("blobs").join(sha)
    }

    fn config_path(&self, sha: &str) -> PathBuf {
        self.root().join("configs").join(sha)
    }

    pub fn has_tree(&self, manifest: &Manifest) -> bool {
        self.tree_path(&tree_digest(manifest)).is_file()
    }

    pub fn tree(&self, digest: &str) -> Result<Option<Manifest>> {
        if !is_hex64(digest) {
            return Ok(None);
        }
        let path = self.tree_path(digest);
        match fs::read_to_string(&path) {
            Ok(c) => Ok(Some(parse_manifest(&c, &path)?)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e).with_context(|| format!("Failed to read {}", path.display())),
        }
    }

    pub fn blob(&self, sha: &str) -> Option<Vec<u8>> {
        if !is_hex64(sha) {
            return None;
        }
        fs::read(self.blob_path(sha)).ok()
    }

    /// Trust `manifest`, storing the content of its files from
    /// `project_root`. A file that no longer matches its hash aborts.
    pub fn add_tree(&self, project_root: &Path, manifest: &Manifest) -> Result<()> {
        for (rel, entry) in manifest {
            let blob = self.blob_path(&entry.sha256);
            if blob.is_file() {
                continue;
            }
            let data = fs::read(project_root.join(rel))
                .with_context(|| format!("Failed to read {rel}"))?;
            if hex_sha256(&data) != entry.sha256 {
                anyhow::bail!("{rel} changed while it was being trusted; run the command again");
            }
            write_private(&blob, &data)?;
        }
        let digest = tree_digest(manifest);
        write_private(&self.tree_path(&digest), manifest_text(manifest).as_bytes())?;
        write_private(
            &self.dirs.worktree_state_dir().join("last-tree"),
            digest.as_bytes(),
        )
    }

    pub fn has_config(&self, data: &[u8]) -> bool {
        self.config_path(&hex_sha256(data)).is_file()
    }

    pub fn add_config(&self, data: &[u8]) -> Result<()> {
        let sha = hex_sha256(data);
        write_private(&self.config_path(&sha), data)?;
        write_private(
            &self.dirs.worktree_state_dir().join("last-config"),
            sha.as_bytes(),
        )
    }

    fn last(&self, name: &str) -> Option<String> {
        [self.dirs.worktree_state_dir(), self.dirs.state_dir()]
            .iter()
            .find_map(|d| fs::read_to_string(d.join(name)).ok())
            .map(|s| s.trim().to_string())
            .filter(|s| is_hex64(s))
    }

    /// The tree this worktree last trusted (falls back to the main worktree's).
    pub fn last_tree(&self) -> Result<Option<Manifest>> {
        match self.last("last-tree") {
            Some(d) => self.tree(&d),
            None => Ok(None),
        }
    }

    /// The mobhook.yaml content this worktree last trusted.
    pub fn last_config(&self) -> Option<Vec<u8>> {
        self.last("last-config")
            .and_then(|sha| fs::read(self.config_path(&sha)).ok())
    }

    /// Import a per-worktree manifest written by mobhook 0.5.0-rc.1.
    pub fn import_legacy(&self) -> Result<()> {
        let legacy = self.dirs.worktree_state_dir().join("trusted.manifest");
        let Ok(content) = fs::read_to_string(&legacy) else {
            return Ok(());
        };
        if let Ok(m) = parse_manifest(&content, &legacy) {
            let digest = tree_digest(&m);
            write_private(&self.tree_path(&digest), manifest_text(&m).as_bytes())?;
            write_private(
                &self.dirs.worktree_state_dir().join("last-tree"),
                digest.as_bytes(),
            )?;
        }
        fs::remove_file(&legacy).ok();
        Ok(())
    }
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Hooks whose exit status only reports (or whose failure would wedge git):
/// an untrusted `.mobhook/` is reported and skipped, never fails the command.
/// reference-transaction aborts ref updates after the work tree changed;
/// post-* statuses are ignored by git or merely become the command's status.
pub fn is_advisory_hook(hook_type: &str) -> bool {
    matches!(
        hook_type,
        "post-checkout"
            | "post-commit"
            | "post-merge"
            | "post-rewrite"
            | "post-applypatch"
            | "post-index-change"
            | "reference-transaction"
            | "pre-auto-gc"
            | "fsmonitor-watchman"
    )
}

/// Exit status of a skipped hook. fsmonitor-watchman's stdout is data:
/// a non-zero exit makes git fall back to a full scan, which is always safe.
pub fn skipped_exit_code(hook_type: &str) -> i32 {
    match hook_type {
        "fsmonitor-watchman" => 1,
        t if is_advisory_hook(t) => 0,
        _ => 1,
    }
}

/// How to bypass one gating hook, where git offers a flag.
pub fn bypass_hint(hook_type: &str) -> Option<&'static str> {
    match hook_type {
        "pre-commit" | "commit-msg" => Some("git commit --no-verify"),
        "pre-merge-commit" => Some("git merge --no-verify"),
        "pre-push" => Some("git push --no-verify"),
        "pre-rebase" => Some("git rebase --no-verify"),
        "applypatch-msg" | "pre-applypatch" => Some("git am --no-verify"),
        "sendemail-validate" => Some("git send-email --no-validate"),
        _ => None,
    }
}

/// Fixed dispatcher content. `hook_type` comes from the allowlist in
/// validate::SUPPORTED_HOOK_TYPES. `bin` is an absolute path to mobhook chosen
/// to survive upgrades and lying outside every work tree of the repository.
/// When it is unusable the dispatcher tries well-known install locations and
/// then ABSOLUTE PATH entries only (a relative entry such as `tools` could
/// resolve to a file from the checked-out branch), skipping any candidate
/// inside this repository and any mobhook older than 0.5.0 (no `hook-run`).
pub fn dispatcher_script(hook_type: &str, bin: Option<&Path>) -> String {
    let bin = bin.and_then(|p| p.to_str()).unwrap_or("");
    let missing_exit = skipped_exit_code(hook_type);
    let skip_line = if missing_exit == 0 || is_advisory_hook(hook_type) {
        format!("skipping the {hook_type} hook (nothing was run)")
    } else {
        format!("refusing to run the {hook_type} hook unverified")
    };
    format!(
        r#"#!/bin/sh
{DISPATCHER_MARKER} for {hook_type} -- written by mobhook, not tracked by git.
# Runs .mobhook/{hook_type} only after mobhook has verified .mobhook/ is trusted.
if [ "${{MOBHOOK:-}}" = "0" ]; then
  echo "mobhook: MOBHOOK=0, skipping {hook_type} hook" >&2
  exit 0
fi
# Directories a branch can write: this work tree, every linked work tree and
# the git common dir. A mobhook inside any of them is never used.
ROOTS=$(pwd -P)
COMMON_DIR=$(git rev-parse --git-common-dir 2>/dev/null) || COMMON_DIR=
if [ -n "$COMMON_DIR" ]; then
  c=$(cd -P "$COMMON_DIR" 2>/dev/null && pwd -P) && ROOTS="$ROOTS
$c"
fi
WT_LIST=$(git worktree list --porcelain 2>/dev/null | sed -n 's/^worktree //p')
set -f
OLD_IFS="$IFS"; IFS='
'
for w in $WT_LIST; do
  r=$(cd -P "$w" 2>/dev/null && pwd -P) && ROOTS="$ROOTS
$r"
done
IFS="$OLD_IFS"
set +f
OLD_FOUND=
# resolve <path>: absolute path with every symlink resolved (portable:
# readlink without -f, then cd -P for the directory part).
resolve() {{
  p=$1; n=0
  while [ -L "$p" ]; do
    n=$((n + 1)); [ "$n" -le 40 ] || return 1
    t=$(readlink "$p") || return 1
    case "$t" in /*) p=$t ;; *) p=$(dirname "$p")/$t ;; esac
  done
  d=$(cd -P "$(dirname "$p")" 2>/dev/null && pwd -P) || return 1
  printf '%s/%s\n' "$d" "$(basename "$p")"
}}
# usable <path>: an executable file that, fully resolved, lies outside ROOTS.
usable() {{
  r=$(resolve "$1") || return 1
  [ -f "$r" ] && [ -x "$r" ] || return 1
  if printf '%s\n' "$ROOTS" | while IFS= read -r root; do
    [ -n "$root" ] || continue
    case "$r" in "$root"/*) exit 1 ;; esac
  done; then return 0; fi
  return 1
}}
# new_enough <path>: mobhook >= 0.5.0 (has hook-run).
new_enough() {{
  v=$("$1" --version 2>/dev/null | sed -n '1s/^mobhook //p')
  case "$v" in
    ""|0.[0-4]|0.[0-4].*|0.[0-4]-*) OLD_FOUND="$1 (${{v:-unknown version}})"; return 1 ;;
  esac
  return 0
}}
MOBHOOK_BIN={bin_q}
if ! usable "$MOBHOOK_BIN"; then
  MOBHOOK_BIN=
  for c in /opt/homebrew/bin/mobhook /usr/local/bin/mobhook "${{HOME:-/nonexistent}}/.cargo/bin/mobhook"; do
    if usable "$c" && new_enough "$c"; then MOBHOOK_BIN="$c"; break; fi
  done
fi
if [ -z "$MOBHOOK_BIN" ]; then
  set -f
  OLD_IFS="$IFS"; IFS=:
  for d in $PATH; do
    case "$d" in
      /*) if usable "$d/mobhook" && new_enough "$d/mobhook"; then MOBHOOK_BIN="$d/mobhook"; break; fi ;;
    esac
  done
  IFS="$OLD_IFS"
  set +f
fi
if [ -z "$MOBHOOK_BIN" ]; then
  if [ -n "$OLD_FOUND" ]; then
    echo "mobhook: mobhook >= 0.5.0 required, found $OLD_FOUND; {skip_line}." >&2
  else
    echo "mobhook: mobhook binary not found, {skip_line}." >&2
  fi
  echo "mobhook: install mobhook >= 0.5.0 outside this repository (see https://github.com/iqbal-mekari/mobhook) and run 'mobhook update', or set MOBHOOK=0 to skip hooks." >&2
  exit {missing_exit}
fi
exec "$MOBHOOK_BIN" hook-run {hook_type} "$@"
"#,
        bin_q = sh_quote(bin),
    )
}

/// The `MOBHOOK_BIN=` value embedded in a dispatcher, read back the way the
/// shell would (single-quoted segments joined by `\'`), so paths containing
/// newlines or quotes round-trip.
pub fn dispatcher_bin(content: &str) -> Option<String> {
    let start = content.find("\nMOBHOOK_BIN=")? + "\nMOBHOOK_BIN=".len();
    let mut chars = content[start..].chars().peekable();
    let mut out = String::new();
    loop {
        match chars.next()? {
            '\'' => loop {
                match chars.next()? {
                    '\'' => break,
                    c => out.push(c),
                }
            },
            '\\' => out.push(chars.next()?),
            '\n' => return Some(out),
            _ => return None,
        }
        if chars.peek().is_none() {
            return Some(out);
        }
    }
}

pub fn is_dispatcher(content: &[u8]) -> bool {
    String::from_utf8_lossy(content)
        .lines()
        .nth(1)
        .is_some_and(|l| l.starts_with(DISPATCHER_MARKER))
}

fn sh_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

impl GitDirs {
    /// Directories a branch can write or that belong to this repository:
    /// every worktree's top level plus the git dirs. A mobhook binary inside
    /// any of them could be replaced by checked-out content.
    pub fn repo_roots(&self) -> Vec<PathBuf> {
        let mut roots = vec![self.git_dir.clone(), self.common_dir.clone()];
        let out = Command::new("git")
            .arg("-C")
            .arg(&self.common_dir)
            .args(["worktree", "list", "--porcelain", "-z"])
            .output();
        if let Ok(out) = out {
            for field in out.stdout.split(|b| *b == 0) {
                if let Some(path) = field.strip_prefix(b"worktree ") {
                    use std::os::unix::ffi::OsStrExt;
                    roots.push(PathBuf::from(std::ffi::OsStr::from_bytes(path)));
                }
            }
        }
        // The main worktree's top level, when the common dir is `<top>/.git`.
        if self.common_dir.file_name().is_some_and(|n| n == ".git") {
            if let Some(top) = self.common_dir.parent() {
                roots.push(top.to_path_buf());
            }
        }
        let mut canon: Vec<PathBuf> = roots
            .into_iter()
            .map(|r| r.canonicalize().unwrap_or(r))
            .collect();
        canon.sort();
        canon.dedup();
        canon
    }
}

/// True when `path` (or what it resolves to) lies under any of `roots`.
pub fn is_inside(path: &Path, roots: &[PathBuf]) -> bool {
    let resolved = path.canonicalize().ok();
    let parent_resolved = path
        .parent()
        .and_then(|p| p.canonicalize().ok())
        .map(|p| p.join(path.file_name().unwrap_or_default()));
    [Some(path.to_path_buf()), resolved, parent_resolved]
        .into_iter()
        .flatten()
        .any(|p| roots.iter().any(|r| p.starts_with(r)))
}

/// Pick an absolute mobhook path for dispatchers that survives upgrades and
/// is outside `excluded` (this repository): see `choose_binary_path`.
pub fn stable_binary_path(excluded: &[PathBuf]) -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let argv0 = std::env::args_os().next().map(PathBuf::from);
    choose_binary_path(
        argv0.as_deref(),
        &exe,
        std::env::var_os("PATH").as_deref(),
        excluded,
    )
}

/// Candidates in order: the invoking path when absolute and outside a
/// Homebrew Cellar, the absolute PATH entry that resolves to this binary,
/// the Homebrew prefix's `bin/mobhook` for a Cellar binary, the executable
/// itself. Any candidate inside `excluded` is skipped; None when all are.
pub fn choose_binary_path(
    argv0: Option<&Path>,
    exe: &Path,
    path_env: Option<&std::ffi::OsStr>,
    excluded: &[PathBuf],
) -> Option<PathBuf> {
    let exe_canon = exe.canonicalize().unwrap_or_else(|_| exe.to_path_buf());
    let same = |p: &Path| p.canonicalize().map(|c| c == exe_canon).unwrap_or(false);
    let in_cellar = |p: &Path| p.to_string_lossy().contains("/Cellar/");

    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Some(a) = argv0 {
        if a.is_absolute() && !in_cellar(a) && same(a) {
            candidates.push(a.to_path_buf());
        }
        if a.components().count() == 1 {
            if let Some(path_env) = path_env {
                for dir in std::env::split_paths(path_env).filter(|d| d.is_absolute()) {
                    let c = dir.join(a);
                    if !in_cellar(&c) && same(&c) {
                        candidates.push(c);
                    }
                }
            }
        }
    }
    let s = exe_canon.to_string_lossy();
    if let Some(idx) = s.find("/Cellar/") {
        let c = PathBuf::from(&s[..idx]).join("bin").join("mobhook");
        if same(&c) {
            candidates.push(c);
        }
    }
    if exe.is_absolute() && !in_cellar(exe) {
        candidates.push(exe.to_path_buf());
    }
    candidates.push(exe_canon.clone());
    candidates.into_iter().find(|c| !is_inside(c, excluded))
}

/// Outcome of recording trust after a mobhook command wrote files.
#[derive(Debug, Default)]
pub struct Recorded {
    /// The current tree (and config) are trusted now.
    pub trusted: bool,
    /// Paths that differ from the last trusted tree and were not produced by
    /// mobhook in a way that is safe to trust automatically.
    pub pending: Diff,
    /// mobhook.yaml was read but is not trusted.
    pub config_untrusted: bool,
    /// Nothing had been trusted in this repository before.
    pub first_setup: bool,
}

/// Inputs of `record`.
pub struct RecordInputs<'a> {
    /// Paths (relative to the project root) whose content mobhook itself
    /// produced: generated hooks, bundled preset files, `create` templates.
    pub written: &'a [String],
    /// Subset of `written` that are project-owned preset config files.
    pub written_configs: &'a [String],
    /// Paths mobhook deleted itself (generated hooks no longer configured).
    pub removed: &'a [String],
    /// The command derived its output from mobhook.yaml.
    pub reads_config: bool,
    /// mobhook wrote mobhook.yaml itself (default template).
    pub config_authored: bool,
    /// The tree before the command ran, if that tree was trusted.
    pub base: Option<Manifest>,
}

/// Trust the current tree automatically only if every difference from the
/// last trusted state is mobhook's own output and the config it read is
/// trusted. Pending (needs `mobhook trust`):
/// - files mobhook did not write that were added, changed (content or exec
///   bit) or removed;
/// - project-owned preset configs mobhook (re)wrote over trusted content
///   that was not itself a bundled default (e.g. a branch deleted a
///   customised gitleaks.toml and mobhook recreated the default).
///
/// On first setup (nothing trusted yet) the current tree is trusted only when
/// it consists solely of mobhook-written files (B12).
pub fn record(project_root: &Path, inputs: RecordInputs<'_>) -> Result<Recorded> {
    let dirs = GitDirs::locate(project_root)?;
    let store = dirs.store();
    store.import_legacy()?;
    let first_setup = !store.exists();

    let tree = scan(project_root)?;
    if !tree.untrusted.is_empty() {
        anyhow::bail!(untrusted_message(&tree.untrusted));
    }
    let config = read_config(project_root)?;

    let base = match inputs.base {
        Some(b) => b,
        None => store.last_tree()?.unwrap_or_default(),
    };
    let written: BTreeSet<&str> = inputs.written.iter().map(String::as_str).collect();
    let configs: BTreeSet<&str> = inputs.written_configs.iter().map(String::as_str).collect();
    let removed: BTreeSet<&str> = inputs.removed.iter().map(String::as_str).collect();
    let mut pending = Diff::default();
    for (p, e) in &tree.entries {
        let old = base.get(p);
        if written.contains(p.as_str()) {
            let overwrote_custom = configs.contains(p.as_str())
                && old.is_some_and(|o| {
                    o.sha256 != e.sha256 && !super::preset::is_bundled_config(p, &o.sha256)
                });
            if overwrote_custom {
                pending.changed.push(p.clone());
            }
            continue;
        }
        match old {
            None => pending.added.push(p.clone()),
            Some(b) if b != e => pending.changed.push(p.clone()),
            Some(_) => {}
        }
    }
    for p in base.keys() {
        if !tree.entries.contains_key(p) && !removed.contains(p.as_str()) {
            pending.removed.push(p.clone());
        }
    }

    let config_ok = !inputs.reads_config
        || inputs.config_authored
        || config.as_ref().is_none_or(|c| store.has_config(c))
        || (first_setup && pending.is_empty());

    let mut out = Recorded {
        trusted: false,
        config_untrusted: !config_ok,
        first_setup,
        pending,
    };
    if config_ok && out.pending.is_empty() {
        store.add_tree(project_root, &tree.entries)?;
        if let Some(c) = &config {
            if inputs.reads_config || store.has_config(c) {
                store.add_config(c)?;
            }
        }
        out.trusted = true;
    }
    Ok(out)
}

pub fn read_config(project_root: &Path) -> Result<Option<Vec<u8>>> {
    let path = project_root.join(CONFIG_FILE);
    match fs::symlink_metadata(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("Failed to read {CONFIG_FILE}")),
        Ok(m) if !m.file_type().is_file() => {
            anyhow::bail!("{CONFIG_FILE} must be a regular file")
        }
        Ok(m) if m.len() > MAX_FILE_BYTES => anyhow::bail!("{CONFIG_FILE} is too large"),
        Ok(_) => Ok(Some(fs::read(&path)?)),
    }
}

pub fn untrusted_message(untrusted: &[(String, &'static str)]) -> String {
    let mut msg = String::from(
        "These entries in .mobhook/ can never be trusted (only regular files are allowed):",
    );
    for (p, why) in untrusted {
        msg.push_str(&format!("\n  {} ({why})", super::review::sanitize(p)));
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
    fn manifest_text_round_trips_paths_with_spaces() {
        let mut m = Manifest::new();
        m.insert(".mobhook/a b/script.sh".into(), entry(true, 'f'));
        m.insert(".mobhook/x".into(), entry(false, '0'));
        let text = manifest_text(&m);
        assert_eq!(parse_manifest(&text, Path::new("m")).unwrap(), m);
        assert_eq!(tree_digest(&m), hex_sha256(text.as_bytes()));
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
    fn b10_scan_refuses_oversized_files() {
        let tmp = tempfile::TempDir::new().unwrap();
        let root = tmp.path();
        fs::create_dir_all(root.join(".mobhook/s")).unwrap();
        let f = fs::File::create(root.join(".mobhook/s/big.bin")).unwrap();
        f.set_len(MAX_FILE_BYTES + 1).unwrap();
        let err = scan(root).unwrap_err();
        assert!(err.to_string().contains("larger than"), "{err}");
    }

    #[test]
    fn b7_snapshot_copies_exactly_what_it_hashes() {
        let tmp = tempfile::TempDir::new().unwrap();
        let root = tmp.path().join("repo");
        fs::create_dir_all(root.join(".mobhook/s")).unwrap();
        fs::write(root.join(".mobhook/s/script.sh"), "echo hi").unwrap();
        fs::set_permissions(
            root.join(".mobhook/s/script.sh"),
            fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        let dest = tmp.path().join("copy");
        let tree = snapshot(&root, &dest).unwrap();
        assert_eq!(tree.entries, scan(&root).unwrap().entries);
        assert_eq!(
            fs::read(dest.join(".mobhook/s/script.sh")).unwrap(),
            b"echo hi"
        );
        let mode = fs::metadata(dest.join(".mobhook/s/script.sh"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o700);
    }

    #[test]
    fn info_b_dispatcher_bin_round_trips_newlines_and_quotes() {
        for bin in ["/opt/a\nb/mobhook", "/x/it's/mobhook", "/plain/mobhook"] {
            let script = dispatcher_script("pre-commit", Some(Path::new(bin)));
            assert_eq!(dispatcher_bin(&script).as_deref(), Some(bin), "{bin:?}");
            let out = Command::new("sh")
                .arg("-n")
                .arg("-c")
                .arg(&script)
                .output()
                .unwrap();
            assert!(out.status.success());
        }
    }

    #[test]
    fn m3_binary_inside_the_repo_is_never_chosen() {
        let tmp = tempfile::TempDir::new().unwrap();
        let repo = tmp.path().canonicalize().unwrap().join("repo");
        fs::create_dir_all(repo.join("tools")).unwrap();
        let inside = repo.join("tools/mobhook");
        fs::write(&inside, "x").unwrap();
        let roots = vec![repo.clone()];
        assert_eq!(
            choose_binary_path(Some(&inside), &inside, None, &roots),
            None
        );
        // Reached through a symlink from outside: still inside once resolved.
        let link = tmp.path().join("mobhook-link");
        std::os::unix::fs::symlink(&inside, &link).unwrap();
        assert!(is_inside(&link, &roots));
    }

    #[test]
    fn dispatcher_is_valid_sh_and_embeds_bin() {
        let bin = Path::new("/opt/it's here/mobhook");
        let script = dispatcher_script("pre-push", Some(bin));
        let out = Command::new("sh")
            .arg("-n")
            .arg("-c")
            .arg(&script)
            .output()
            .unwrap();
        assert!(out.status.success());
        assert!(is_dispatcher(script.as_bytes()));
        assert_eq!(dispatcher_bin(&script).as_deref(), bin.to_str());
    }

    #[test]
    fn b4_binary_path_prefers_stable_homebrew_link() {
        let tmp = tempfile::TempDir::new().unwrap();
        let prefix = tmp.path().canonicalize().unwrap();
        let cellar_bin = prefix.join("Cellar/mobhook/0.5.0/bin");
        fs::create_dir_all(&cellar_bin).unwrap();
        fs::write(cellar_bin.join("mobhook"), "x").unwrap();
        fs::create_dir_all(prefix.join("bin")).unwrap();
        std::os::unix::fs::symlink(cellar_bin.join("mobhook"), prefix.join("bin/mobhook")).unwrap();
        let exe = cellar_bin.join("mobhook");
        let stable = prefix.join("bin/mobhook");

        // Invoked through PATH by name.
        let path_env =
            std::ffi::OsString::from(format!("relative:{}", prefix.join("bin").display()));
        assert_eq!(
            choose_binary_path(Some(Path::new("mobhook")), &exe, Some(&path_env), &[]),
            Some(stable.clone())
        );
        // current_exe resolved into the Cellar, argv0 unhelpful.
        assert_eq!(
            choose_binary_path(None, &exe, None, &[]),
            Some(stable.clone())
        );
        // Invoked by the stable absolute path.
        assert_eq!(
            choose_binary_path(Some(&stable), &exe, None, &[]),
            Some(stable)
        );
    }
}
