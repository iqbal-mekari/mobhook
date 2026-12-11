use anyhow::{Context, Result};
use git2::{Cred, CredentialType};
use sha2::{Digest, Sha256};
use std::cell::Cell;
use std::collections::HashMap;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Once;
use std::time::{Duration, SystemTime};

use super::config::RemoteConfig;
use super::logger::Logger;
use super::net::{self, RemoteScheme};
use super::tools::mobhook_home_from;
pub use super::validate::is_full_commit_sha;

/// A mutable ref (branch/tag) cache is reused for this long before re-fetching.
/// A pinned commit is immutable and is reused for as long as it verifies.
const STALE_THRESHOLD: Duration = Duration::from_secs(300); // 5 minutes

/// Remote rule archives are small text bundles; anything larger is refused.
const MAX_ARCHIVE_BYTES: u64 = 20 * 1024 * 1024;
const MAX_EXTRACTED_BYTES: u64 = 100 * 1024 * 1024;
const MAX_ARCHIVE_ENTRIES: usize = 10_000;
/// Deepest directory level indexed under presets/.
const MAX_INDEX_DEPTH: usize = 16;
/// libgit2 re-asks for credentials after a rejected attempt; stop eventually.
const MAX_CREDENTIAL_ATTEMPTS: usize = 3;
/// libgit2 transport timeouts (process-wide; see `init_transport_timeouts`).
pub const GIT_CONNECT_TIMEOUT_MS: i32 = 30_000;
pub const GIT_IO_TIMEOUT_MS: i32 = 120_000;

pub struct RemoteSync<'a> {
    logger: &'a Logger,
    cache_root: Option<PathBuf>,
}

impl<'a> RemoteSync<'a> {
    pub fn new(logger: &'a Logger) -> Self {
        Self {
            logger,
            cache_root: None,
        }
    }

    /// Use `cache_root` instead of ~/.mobhook/cache.
    pub fn with_cache_root(logger: &'a Logger, cache_root: &Path) -> Self {
        Self {
            logger,
            cache_root: Some(cache_root.to_path_buf()),
        }
    }

    fn cache_base(&self) -> Result<PathBuf> {
        match &self.cache_root {
            Some(root) => Ok(root.clone()),
            None => Ok(mobhook_home_from(dirs::home_dir())?.join("cache")),
        }
    }

    /// One cache directory per (url, ref, sha256): switching `remote.ref` can
    /// never reuse rules synced for another ref.
    fn cache_key(remote: &RemoteConfig) -> String {
        let material = format!(
            "{}\n{}\n{}",
            remote.url,
            remote.ref_,
            remote.sha256.as_deref().unwrap_or("")
        );
        let hash: String = Sha256::digest(material.as_bytes())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        hash[..16].to_string()
    }

    pub fn cache_dir_for(&self, remote: &RemoteConfig) -> Result<PathBuf> {
        Ok(self.cache_base()?.join(Self::cache_key(remote)))
    }

    /// Fetch-time stamp, kept next to (not inside) the cache so it never
    /// shows up as an untracked file in the cached checkout.
    fn stamp_for(cache_dir: &Path) -> PathBuf {
        let mut name = cache_dir.file_name().unwrap_or_default().to_os_string();
        name.push(".fetched");
        cache_dir.with_file_name(name)
    }

    /// Sync remote and return a map of relative paths to absolute file paths.
    /// Uses the network when the cache is missing, stale or fails verification.
    pub fn sync_and_get_files(&self, remote: &RemoteConfig) -> Result<HashMap<String, PathBuf>> {
        remote.validate()?;
        let scheme = net::validate_remote_url(&remote.url)?;
        init_transport_timeouts();
        let cache_dir = self.cache_dir_for(remote)?;

        if remote.is_archive() {
            self.sync_archive(remote, scheme, &cache_dir)?;
        } else {
            self.warn_if_mutable_ref(&remote.ref_);
            self.sync_git(remote, scheme, &cache_dir)?;
        }

        self.index_preset_files(&cache_dir)
    }

    /// No network: the indexed files of an existing cache that still verifies
    /// for `remote` (pinned commit checked out, no local modifications), or
    /// None when there is no such cache.
    pub fn cached_files(&self, remote: &RemoteConfig) -> Result<Option<HashMap<String, PathBuf>>> {
        remote.validate()?;
        let cache_dir = self.cache_dir_for(remote)?;
        if !cache_dir.exists() {
            return Ok(None);
        }
        let verified = if remote.is_archive() {
            archive_marker_matches(&cache_dir, remote)
        } else {
            match self.verify_git_cache(&cache_dir, remote) {
                Ok(()) => true,
                Err(e) => {
                    self.logger
                        .detail(&format!("Ignoring remote rules cache: {e:#}"));
                    false
                }
            }
        };
        if !verified {
            return Ok(None);
        }
        self.index_preset_files(&cache_dir).map(Some)
    }

    /// Force re-clone.
    pub fn force_update(&self, remote: &RemoteConfig) -> Result<HashMap<String, PathBuf>> {
        remote.validate()?;
        let cache_dir = self.cache_dir_for(remote)?;
        if cache_dir.exists() {
            fs::remove_dir_all(&cache_dir)?;
        }
        self.sync_and_get_files(remote)
    }

    fn warn_if_mutable_ref(&self, ref_: &str) {
        if !is_full_commit_sha(ref_) {
            self.logger.warn(&format!(
                "remote.ref {:?} can move; pin a full commit SHA so synced rules cannot change underneath you",
                ref_
            ));
        }
    }

    fn is_stale(&self, cache_dir: &Path) -> bool {
        let stamp = Self::stamp_for(cache_dir);
        match fs::metadata(&stamp) {
            Ok(meta) => {
                let modified = meta.modified().unwrap_or(SystemTime::UNIX_EPOCH);
                SystemTime::now()
                    .duration_since(modified)
                    .unwrap_or(Duration::MAX)
                    > STALE_THRESHOLD
            }
            Err(_) => true,
        }
    }

    fn touch_cache(&self, cache_dir: &Path) {
        fs::write(Self::stamp_for(cache_dir), "").ok();
    }

    fn sync_git(
        &self,
        remote: &RemoteConfig,
        scheme: RemoteScheme,
        cache_dir: &Path,
    ) -> Result<()> {
        let pinned = is_full_commit_sha(&remote.ref_);
        if cache_dir.exists() {
            match self.verify_git_cache(cache_dir, remote) {
                Ok(()) if pinned => {
                    self.logger
                        .detail("Using cached remote rules (pinned commit verified)");
                    return Ok(());
                }
                Ok(()) if !self.is_stale(cache_dir) => {
                    self.logger
                        .detail("Using cached remote rules (< 5 min old)");
                    return Ok(());
                }
                Ok(()) => {
                    self.pull(cache_dir, &remote.ref_)?;
                }
                Err(e) => {
                    self.logger.warn(&format!(
                        "Discarding remote rules cache that failed verification: {e:#}"
                    ));
                    fs::remove_dir_all(cache_dir)
                        .with_context(|| format!("Failed to remove {}", cache_dir.display()))?;
                    self.clone_repo(&remote.url, scheme, cache_dir, &remote.ref_)?;
                }
            }
        } else {
            self.clone_repo(&remote.url, scheme, cache_dir, &remote.ref_)?;
        }

        self.verify_git_cache(cache_dir, remote)?;
        self.touch_cache(cache_dir);
        Ok(())
    }

    /// The cached checkout must be clean, and for a pinned ref its HEAD must be
    /// exactly the pinned commit.
    fn verify_git_cache(&self, cache_dir: &Path, remote: &RemoteConfig) -> Result<()> {
        let repo =
            git2::Repository::open(cache_dir).context("Failed to open cached remote repo")?;
        let head = repo
            .head()
            .context("Cached remote repo has no HEAD")?
            .peel_to_commit()
            .context("Cached remote HEAD is not a commit")?
            .id()
            .to_string();
        if is_full_commit_sha(&remote.ref_) && !head.eq_ignore_ascii_case(&remote.ref_) {
            anyhow::bail!(
                "cached remote rules are at {head}, not the pinned commit {}",
                remote.ref_
            );
        }
        let mut opts = git2::StatusOptions::new();
        opts.include_untracked(true)
            .recurse_untracked_dirs(true)
            .include_ignored(false);
        let statuses = repo
            .statuses(Some(&mut opts))
            .context("Failed to check cached remote repo status")?;
        if !statuses.is_empty() {
            anyhow::bail!("cached remote rules were modified locally");
        }
        Ok(())
    }

    fn clone_repo(&self, url: &str, scheme: RemoteScheme, dest: &Path, ref_: &str) -> Result<()> {
        let shown = net::redact_url(url);
        self.logger
            .info(&format!("Cloning remote rules from {shown}..."));

        let result = if net::archive_kind(url)?.is_some() {
            Err(anyhow::anyhow!(
                "Archive remotes are downloaded, not cloned ({shown})"
            ))
        } else if scheme != RemoteScheme::Https && scheme != RemoteScheme::Ssh {
            Err(anyhow::anyhow!("Unsupported remote ({shown})"))
        } else {
            fs::create_dir_all(dest)
                .map_err(anyhow::Error::from)
                .and_then(|_| self.clone_git(url, dest, ref_))
        };

        // Never leave a half-populated cache that a later run would trust.
        // Best effort: the original error is the one worth reporting.
        if result.is_err() {
            fs::remove_dir_all(dest).ok();
        }
        result
    }

    /// Clone with libgit2. Callers validate `url` first (see `clone_repo`).
    fn clone_git(&self, url: &str, dest: &Path, ref_: &str) -> Result<()> {
        let shown = net::redact_url(url);
        let repo = git2::build::RepoBuilder::new()
            .fetch_options(fetch_options())
            .clone(url, dest)
            .with_context(|| format!("Failed to clone {shown}"))?;

        let (object, reference) = repo
            .revparse_ext(ref_)
            .with_context(|| format!("Failed to find ref '{ref_}'"))?;

        repo.checkout_tree(&object, None)
            .with_context(|| format!("Failed to checkout '{ref_}'"))?;

        match reference {
            Some(gref) => {
                let name = gref.name().unwrap_or(ref_);
                repo.set_head(name)?;
            }
            None => {
                repo.set_head_detached(object.id())?;
            }
        }

        self.logger.success("Cloned remote rules");
        Ok(())
    }

    fn pull(&self, dir: &Path, ref_: &str) -> Result<()> {
        self.logger.info("Updating remote rules...");

        let repo = git2::Repository::open(dir).context("Failed to open cached remote repo")?;

        let mut remote = repo
            .find_remote("origin")
            .context("Failed to find 'origin' remote")?;

        // A pinned commit never changes: only fetch if the cache lacks it.
        if is_full_commit_sha(ref_) {
            let oid = git2::Oid::from_str(ref_)?;
            if repo.find_commit(oid).is_err() {
                remote
                    .fetch::<&str>(&[], Some(&mut fetch_options()), None)
                    .context("Failed to fetch from remote")?;
            }
            let commit = repo
                .find_commit(oid)
                .with_context(|| format!("Pinned commit {ref_} not found in remote"))?;
            repo.checkout_tree(commit.as_object(), None)?;
            repo.set_head_detached(oid)?;
            self.logger.success("Updated remote rules");
            return Ok(());
        }

        // `ref_` passed validate_remote_ref: a plain name, never a refspec.
        remote
            .fetch(&[ref_], Some(&mut fetch_options()), None)
            .context("Failed to fetch from remote")?;

        let fetch_head = repo
            .find_reference("FETCH_HEAD")
            .context("Failed to find FETCH_HEAD")?;
        let fetch_commit = repo.reference_to_annotated_commit(&fetch_head)?;
        let commit = repo.find_commit(fetch_commit.id())?;

        repo.checkout_tree(commit.as_object(), None)?;
        repo.set_head_detached(fetch_commit.id())?;

        self.logger.success("Updated remote rules");
        Ok(())
    }

    /// Archives are re-downloaded on every sync (never `git pull`ed) and
    /// unpacked only after the bytes match `remote.sha256`.
    fn sync_archive(&self, remote: &RemoteConfig, scheme: RemoteScheme, dest: &Path) -> Result<()> {
        let shown = net::redact_url(&remote.url);
        if scheme != RemoteScheme::Https {
            anyhow::bail!("Archive remotes must use https:// ({shown})");
        }
        let expected = remote
            .sha256
            .as_deref()
            .context("remote.sha256 is required for archive remotes")?;
        self.logger
            .info(&format!("Downloading remote rules from {shown}..."));
        let bytes = net::download_capped(&remote.url, MAX_ARCHIVE_BYTES)?;
        self.install_archive(&bytes, expected, dest)
            .with_context(|| format!("Refusing remote rules from {shown}"))?;
        self.logger.success("Downloaded remote rules");
        Ok(())
    }

    /// Verify `bytes` against `expected_sha256`, unpack into a fresh staging
    /// dir next to `dest`, then swap it into place.
    fn install_archive(&self, bytes: &[u8], expected_sha256: &str, dest: &Path) -> Result<()> {
        verify_sha256(bytes, expected_sha256)?;
        let parent = dest.parent().context("Cache directory has no parent")?;
        fs::create_dir_all(parent)?;
        let staging = tempfile::Builder::new()
            .prefix(".mobhook-archive-")
            .tempdir_in(parent)
            .context("Failed to create staging dir for remote rules")?;
        let skipped = extract_tar_gz(
            bytes,
            staging.path(),
            MAX_EXTRACTED_BYTES,
            MAX_ARCHIVE_ENTRIES,
        )
        .context("Failed to unpack archive")?;
        for name in skipped {
            self.logger
                .warn(&format!("Skipped non-regular archive entry {name:?}"));
        }
        if dest.exists() {
            fs::remove_dir_all(dest)
                .with_context(|| format!("Failed to remove {}", dest.display()))?;
        }
        let staged = staging.keep();
        if let Err(e) = fs::rename(&staged, dest) {
            fs::remove_dir_all(&staged).ok();
            return Err(e).with_context(|| format!("Failed to install {}", dest.display()));
        }
        fs::write(archive_marker(dest), expected_sha256.to_ascii_lowercase())?;
        self.touch_cache(dest);
        Ok(())
    }

    fn index_preset_files(&self, cache_dir: &Path) -> Result<HashMap<String, PathBuf>> {
        let presets_dir = cache_dir.join("presets");
        let mut result = HashMap::new();

        match fs::symlink_metadata(&presets_dir) {
            Ok(meta) if meta.is_dir() => {}
            Ok(meta) if meta.file_type().is_symlink() => {
                self.logger
                    .warn("Skipping remote presets/: it is a symlink");
                return Ok(result);
            }
            _ => return Ok(result),
        }

        let root = cache_dir
            .canonicalize()
            .with_context(|| format!("Failed to resolve {}", cache_dir.display()))?;
        let mut skipped = Vec::new();

        for entry in walk_files(&presets_dir, 0, &mut skipped)? {
            let rel = entry
                .strip_prefix(&presets_dir)
                .context("Indexed file outside presets/")?
                .to_string_lossy()
                .to_string();
            // Belt and braces: only hand out paths that really live in the cache.
            let resolved = entry.canonicalize()?;
            if !resolved.starts_with(&root) {
                skipped.push(entry);
                continue;
            }
            result.insert(rel, resolved);
        }

        for path in skipped {
            let rel = path.strip_prefix(&presets_dir).unwrap_or(&path);
            self.logger.warn(&format!(
                "Skipping symlink in remote rules: presets/{}",
                rel.display()
            ));
        }

        Ok(result)
    }
}

fn archive_marker(dest: &Path) -> PathBuf {
    let mut name = dest.file_name().unwrap_or_default().to_os_string();
    name.push(".sha256");
    dest.with_file_name(name)
}

fn archive_marker_matches(dest: &Path, remote: &RemoteConfig) -> bool {
    match (fs::read_to_string(archive_marker(dest)), &remote.sha256) {
        (Ok(found), Some(expected)) => found.trim().eq_ignore_ascii_case(expected),
        _ => false,
    }
}

pub fn verify_sha256(bytes: &[u8], expected_hex: &str) -> Result<()> {
    let actual: String = Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    if !actual.eq_ignore_ascii_case(expected_hex) {
        anyhow::bail!("SHA-256 mismatch: expected {expected_hex}, got {actual}");
    }
    Ok(())
}

/// Bound every libgit2 network operation. libgit2 has no timeouts by
/// default, so a stalled server would hang `mobhook fetch` forever.
pub fn init_transport_timeouts() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        // SAFETY: these setters only store an int in libgit2's global options;
        // they run once, before this process starts any libgit2 transfer.
        unsafe {
            let _ = git2::opts::set_server_connect_timeout_in_milliseconds(GIT_CONNECT_TIMEOUT_MS);
            let _ = git2::opts::set_server_timeout_in_milliseconds(GIT_IO_TIMEOUT_MS);
        }
    });
}

/// Collect regular files under `dir` without following symlinks; symlinks are
/// reported in `skipped`. Fails past MAX_INDEX_DEPTH.
fn walk_files(dir: &Path, depth: usize, skipped: &mut Vec<PathBuf>) -> Result<Vec<PathBuf>> {
    if depth > MAX_INDEX_DEPTH {
        anyhow::bail!(
            "Remote rules nest deeper than {MAX_INDEX_DEPTH} levels at {}",
            dir.display()
        );
    }

    let mut files = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        // DirEntry::file_type does not follow symlinks.
        let file_type = entry.file_type()?;
        if file_type.is_symlink() {
            skipped.push(path);
        } else if file_type.is_dir() {
            files.extend(walk_files(&path, depth + 1, skipped)?);
        } else if file_type.is_file() {
            files.push(path);
        }
    }
    Ok(files)
}

/// Unpack only regular files and directories, within size and entry limits.
/// Returns the names of skipped entries (symlinks, hard links, devices, or paths
/// escaping `dest`, which tar's `unpack_in` refuses).
fn extract_tar_gz<R: Read>(
    reader: R,
    dest: &Path,
    max_bytes: u64,
    max_entries: usize,
) -> Result<Vec<String>> {
    let mut archive = tar::Archive::new(flate2::read::GzDecoder::new(reader));
    let mut total: u64 = 0;
    let mut skipped = Vec::new();

    for (i, entry) in archive.entries()?.enumerate() {
        if i >= max_entries {
            anyhow::bail!("Archive has more than {max_entries} entries");
        }
        let mut entry = entry?;
        let name = entry.path()?.to_string_lossy().to_string();
        let kind = entry.header().entry_type();
        if !kind.is_file() && !kind.is_dir() {
            skipped.push(name);
            continue;
        }

        total = total.saturating_add(entry.header().size()?);
        if total > max_bytes {
            anyhow::bail!("Archive expands to more than {max_bytes} bytes");
        }
        if !entry.unpack_in(dest)? {
            skipped.push(name);
        }
    }

    Ok(skipped)
}

/// Transport security notes:
/// - HTTPS: libgit2 verifies the server certificate chain and host name; with
///   no `certificate_check` callback an invalid certificate aborts the fetch.
/// - SSH: the vendored libgit2 (1.9, libssh2 backend) checks the host key
///   against ~/.ssh/known_hosts (hashed entries included) and rejects unknown
///   or mismatched keys with "invalid or unknown remote ssh hostkey" unless a
///   callback overrides it. mobhook therefore installs NO certificate_check
///   callback: one that returned CertificateOk would disable both checks.
///   Limitation: an @cert-authority / @revoked marker or a non-default
///   UserKnownHostsFile in ~/.ssh/config is not honoured by libssh2.
fn fetch_options<'cb>() -> git2::FetchOptions<'cb> {
    let mut callbacks = git2::RemoteCallbacks::new();
    callbacks.credentials(credentials_handler(git2::Config::open_default));
    let mut options = git2::FetchOptions::new();
    options.remote_callbacks(callbacks);
    options
}

/// Credentials come only from the user's environment -- ssh-agent for SSH, the
/// configured git credential helper for HTTPS -- never from mobhook.yaml.
fn credentials_handler<F>(
    git_config: F,
) -> impl FnMut(&str, Option<&str>, CredentialType) -> Result<Cred, git2::Error>
where
    F: Fn() -> Result<git2::Config, git2::Error>,
{
    let attempts = Cell::new(0usize);
    move |url, username, allowed| {
        attempts.set(attempts.get() + 1);
        if attempts.get() > MAX_CREDENTIAL_ATTEMPTS {
            return Err(git2::Error::from_str(
                "authentication failed: check your ssh-agent keys or git credential helper",
            ));
        }

        if allowed.contains(CredentialType::SSH_KEY) {
            return Cred::ssh_key_from_agent(username.unwrap_or("git"));
        }
        if allowed.contains(CredentialType::USER_PASS_PLAINTEXT) {
            return Cred::credential_helper(&git_config()?, url, username);
        }
        if allowed.contains(CredentialType::USERNAME) {
            return Cred::username(username.unwrap_or("git"));
        }
        if allowed.contains(CredentialType::DEFAULT) {
            return Cred::default();
        }
        Err(git2::Error::from_str(
            "no supported credential type: use ssh-agent or a git credential helper",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use tempfile::TempDir;

    fn sync_in<'a>(tmp: &TempDir, logger: &'a Logger) -> RemoteSync<'a> {
        RemoteSync::with_cache_root(logger, &tmp.path().join("cache"))
    }

    fn remote(url: &str, ref_: &str) -> RemoteConfig {
        RemoteConfig {
            url: url.to_string(),
            ref_: ref_.to_string(),
            sha256: None,
        }
    }

    #[test]
    fn libgit2_has_https_and_ssh_transports() {
        // git2 >= 0.21 has no default features; remote sync needs both transports.
        let version = git2::Version::get();
        assert!(version.https(), "libgit2 built without https");
        assert!(version.ssh(), "libgit2 built without ssh");
    }

    #[test]
    fn f1_cache_dir_is_keyed_by_url_and_ref() {
        let tmp = TempDir::new().unwrap();
        let logger = Logger::quiet();
        let sync = sync_in(&tmp, &logger);
        let url = "https://example.com/org/rules.git";
        let main = sync.cache_dir_for(&remote(url, "main")).unwrap();
        let pinned = sync.cache_dir_for(&remote(url, &"a".repeat(40))).unwrap();
        let other = sync
            .cache_dir_for(&remote("https://example.com/org/other.git", "main"))
            .unwrap();
        assert_ne!(main, pinned);
        assert_ne!(main, other);
        assert_eq!(main, sync.cache_dir_for(&remote(url, "main")).unwrap());
    }

    /// Local origin repo on branch `main`; returns the commit id of each commit.
    fn origin_repo(dir: &Path, commits: &[&str]) -> Vec<String> {
        let mut opts = git2::RepositoryInitOptions::new();
        opts.initial_head("main");
        let repo = git2::Repository::init_opts(dir, &opts).unwrap();
        let sig = git2::Signature::now("Test", "te****@test.com").unwrap();
        let mut ids = Vec::new();
        for content in commits {
            fs::create_dir_all(dir.join("presets/security")).unwrap();
            fs::write(dir.join("presets/security/rules.toml"), content).unwrap();
            let mut index = repo.index().unwrap();
            index
                .add_all(["*"], git2::IndexAddOption::DEFAULT, None)
                .unwrap();
            index.write().unwrap();
            let tree = repo.find_tree(index.write_tree().unwrap()).unwrap();
            let parents: Vec<git2::Commit> = repo
                .head()
                .ok()
                .and_then(|h| h.peel_to_commit().ok())
                .into_iter()
                .collect();
            let parent_refs: Vec<&git2::Commit> = parents.iter().collect();
            let id = repo
                .commit(Some("HEAD"), &sig, &sig, content, &tree, &parent_refs)
                .unwrap();
            ids.push(id.to_string());
        }
        ids
    }

    #[test]
    fn full_commit_sha_detection() {
        assert!(is_full_commit_sha(&"a".repeat(40)));
        assert!(is_full_commit_sha(
            &"0123456789abcdefABCDEF".repeat(3)[..40]
        ));
        assert!(is_full_commit_sha(&"b".repeat(64)));
        assert!(!is_full_commit_sha("main"));
        assert!(!is_full_commit_sha("v1.2.3"));
        assert!(!is_full_commit_sha(&"a".repeat(39)));
        assert!(!is_full_commit_sha(&"g".repeat(40)));
    }

    #[test]
    fn sync_rejects_insecure_urls_before_touching_cache() {
        let tmp = TempDir::new().unwrap();
        let logger = Logger::quiet();
        let sync = sync_in(&tmp, &logger);
        for url in [
            "http://example.com/rules.git",
            "git://example.com/rules.git",
            "file:///etc",
            "https://tok3n@example.com/rules.git",
        ] {
            assert!(
                sync.sync_and_get_files(&remote(url, "main")).is_err(),
                "{url}"
            );
            assert!(sync.force_update(&remote(url, "main")).is_err(), "{url}");
        }
        assert!(!tmp.path().join("cache").exists());
    }

    #[test]
    fn ssh_archive_url_is_rejected() {
        let tmp = TempDir::new().unwrap();
        let logger = Logger::quiet();
        let sync = sync_in(&tmp, &logger);
        let dest = tmp.path().join("dest");
        let mut r = remote("ssh://git@host/rules.tar.gz", "main");
        r.sha256 = Some("a".repeat(64));
        let err = sync.sync_archive(&r, RemoteScheme::Ssh, &dest).unwrap_err();
        assert!(err.to_string().contains("https://"));
        assert!(!dest.exists(), "failed sync must not leave a cache dir");
        let err = sync
            .clone_repo(
                "ssh://git@host/rules.tar.gz",
                RemoteScheme::Ssh,
                &dest,
                "main",
            )
            .unwrap_err();
        assert!(err.to_string().contains("downloaded"), "{err}");
        assert!(!dest.exists());
    }

    #[test]
    fn f1_verify_rejects_wrong_head_and_local_edits() {
        let tmp = TempDir::new().unwrap();
        let logger = Logger::quiet();
        let origin = tmp.path().join("origin");
        let ids = origin_repo(&origin, &["v1", "v2"]);
        let sync = sync_in(&tmp, &logger);
        let cache = tmp.path().join("cache").join("x");
        sync.clone_git(origin.to_str().unwrap(), &cache, &ids[0])
            .unwrap();
        let url = "https://example.com/org/rules.git";

        sync.verify_git_cache(&cache, &remote(url, &ids[0]))
            .unwrap();
        let err = sync
            .verify_git_cache(&cache, &remote(url, &ids[1]))
            .unwrap_err();
        assert!(err.to_string().contains("not the pinned commit"), "{err}");

        fs::write(cache.join("presets/security/rules.toml"), "tampered").unwrap();
        let err = sync
            .verify_git_cache(&cache, &remote(url, &ids[0]))
            .unwrap_err();
        assert!(err.to_string().contains("modified locally"), "{err}");
    }

    #[test]
    fn f1_cached_files_only_returns_verified_pinned_cache() {
        let tmp = TempDir::new().unwrap();
        let logger = Logger::quiet();
        let origin = tmp.path().join("origin");
        let ids = origin_repo(&origin, &["v1", "v2"]);
        let sync = sync_in(&tmp, &logger);
        let url = "https://example.com/org/rules.git";

        let pinned = remote(url, &ids[0]);
        assert!(sync.cached_files(&pinned).unwrap().is_none());
        let dir = sync.cache_dir_for(&pinned).unwrap();
        sync.clone_git(origin.to_str().unwrap(), &dir, &ids[0])
            .unwrap();
        let files = sync.cached_files(&pinned).unwrap().unwrap();
        assert!(files.contains_key("security/rules.toml"));

        // Same URL, other pinned commit: a different cache, nothing reused.
        assert!(sync.cached_files(&remote(url, &ids[1])).unwrap().is_none());

        // Cache moved to another commit behind mobhook's back: refused.
        sync.pull(&dir, &ids[1]).unwrap();
        assert!(sync.cached_files(&pinned).unwrap().is_none());
    }

    #[test]
    fn f1_mismatched_pinned_cache_is_not_used_even_when_fresh() {
        let tmp = TempDir::new().unwrap();
        let logger = Logger::quiet();
        let origin = tmp.path().join("origin");
        let ids = origin_repo(&origin, &["v1", "v2"]);
        let sync = sync_in(&tmp, &logger);
        // Unreachable: any attempt to re-clone fails fast, without network.
        let r = remote("https://127.0.0.1:9/org/rules.git", &ids[1]);
        let dir = sync.cache_dir_for(&r).unwrap();
        sync.clone_git(origin.to_str().unwrap(), &dir, &ids[0])
            .unwrap();
        sync.touch_cache(&dir);

        assert!(sync.sync_and_get_files(&r).is_err());
        assert!(!dir.exists(), "unverified cache must be discarded");
    }

    #[test]
    fn f12_archive_checksum_is_verified_before_unpacking() {
        let tmp = TempDir::new().unwrap();
        let logger = Logger::quiet();
        let sync = sync_in(&tmp, &logger);
        let archive = tar_gz(|b| add_file(b, "presets/security/gitleaks.toml", b"x = 1"));
        let good: String = Sha256::digest(&archive)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let dest = tmp.path().join("cache").join("arch");

        let err = sync
            .install_archive(&archive, &"0".repeat(64), &dest)
            .unwrap_err();
        assert!(err.to_string().contains("mismatch"), "{err}");
        assert!(!dest.exists());

        sync.install_archive(&archive, &good, &dest).unwrap();
        assert!(dest.join("presets/security/gitleaks.toml").is_file());
        let mut r = remote("https://example.com/rules.tar.gz", "main");
        r.sha256 = Some(good.clone());
        assert!(archive_marker_matches(&dest, &r));
        r.sha256 = Some("1".repeat(64));
        assert!(!archive_marker_matches(&dest, &r));
    }

    #[test]
    fn f12_stale_archive_cache_is_redownloaded_not_pulled() {
        let tmp = TempDir::new().unwrap();
        let logger = Logger::quiet();
        let sync = sync_in(&tmp, &logger);
        let mut r = remote("https://127.0.0.1:9/rules.tar.gz", "main");
        r.sha256 = Some("a".repeat(64));
        let dir = sync.cache_dir_for(&r).unwrap();
        fs::create_dir_all(dir.join("presets")).unwrap();

        let err = format!("{:#}", sync.sync_and_get_files(&r).unwrap_err());
        assert!(err.contains("download"), "{err}");
        assert!(!err.contains("cached remote repo"), "{err}");
    }

    #[test]
    fn f12_zip_remote_is_refused_before_network() {
        let tmp = TempDir::new().unwrap();
        let logger = Logger::quiet();
        let sync = sync_in(&tmp, &logger);
        let mut r = remote("https://127.0.0.1:9/rules.zip", "main");
        r.sha256 = Some("a".repeat(64));
        let err = format!("{:#}", sync.sync_and_get_files(&r).unwrap_err());
        assert!(err.contains(".zip"), "{err}");
    }

    #[test]
    fn f16_transport_timeouts_are_set() {
        init_transport_timeouts();
        // SAFETY: getters only read libgit2's global options.
        unsafe {
            assert_eq!(
                git2::opts::get_server_connect_timeout_in_milliseconds().unwrap(),
                GIT_CONNECT_TIMEOUT_MS
            );
            assert_eq!(
                git2::opts::get_server_timeout_in_milliseconds().unwrap(),
                GIT_IO_TIMEOUT_MS
            );
        }
    }

    #[test]
    fn f16_libgit2_checks_ssh_known_hosts() {
        // libgit2 >= 1.4 with libssh2 verifies SSH host keys against
        // ~/.ssh/known_hosts when no certificate_check callback is installed.
        let (major, minor, _) = git2::Version::get().libgit2_version();
        assert!((major, minor) >= (1, 4), "libgit2 {major}.{minor}");
    }

    #[test]
    fn no_home_dir_fails_closed() {
        let err = mobhook_home_from(None).unwrap_err();
        assert!(err.to_string().contains("home directory"));
        let base = mobhook_home_from(Some(PathBuf::from("/home/u"))).unwrap();
        assert_eq!(base, PathBuf::from("/home/u/.mobhook"));
    }

    #[test]
    fn clone_and_pull_pinned_commit_from_local_origin() {
        let tmp = TempDir::new().unwrap();
        let logger = Logger::quiet();
        let origin = tmp.path().join("origin");
        let ids = origin_repo(&origin, &["v1", "v2"]);
        let sync = sync_in(&tmp, &logger);
        let cache = tmp.path().join("cache").join("pinned");

        // clone_git skips URL validation, which is what lets a local path be used here.
        sync.clone_git(origin.to_str().unwrap(), &cache, &ids[0])
            .unwrap();
        let rules = cache.join("presets/security/rules.toml");
        assert_eq!(fs::read_to_string(&rules).unwrap(), "v1");
        let repo = git2::Repository::open(&cache).unwrap();
        assert_eq!(repo.head().unwrap().target().unwrap().to_string(), ids[0]);

        sync.pull(&cache, &ids[1]).unwrap();
        assert_eq!(fs::read_to_string(&rules).unwrap(), "v2");

        let files = sync.index_preset_files(&cache).unwrap();
        assert!(files.contains_key("security/rules.toml"));
    }

    #[test]
    fn clone_mutable_branch_still_works() {
        let tmp = TempDir::new().unwrap();
        let logger = Logger::quiet();
        let origin = tmp.path().join("origin");
        origin_repo(&origin, &["v1"]);
        let sync = sync_in(&tmp, &logger);
        let cache = tmp.path().join("cache").join("branch");

        sync.warn_if_mutable_ref("main");
        sync.clone_git(origin.to_str().unwrap(), &cache, "main")
            .unwrap();
        assert!(cache.join("presets/security/rules.toml").is_file());
    }

    #[test]
    fn pull_unknown_pinned_commit_fails() {
        let tmp = TempDir::new().unwrap();
        let logger = Logger::quiet();
        let origin = tmp.path().join("origin");
        let ids = origin_repo(&origin, &["v1"]);
        let sync = sync_in(&tmp, &logger);
        let cache = tmp.path().join("cache").join("x");
        sync.clone_git(origin.to_str().unwrap(), &cache, &ids[0])
            .unwrap();

        let err = sync.pull(&cache, &"f".repeat(40)).unwrap_err();
        assert!(err.to_string().contains("not found"));
    }

    #[test]
    fn index_skips_symlinks_and_loops() {
        let tmp = TempDir::new().unwrap();
        let logger = Logger::quiet();
        let secret = tmp.path().join("secret.txt");
        fs::write(&secret, "local file").unwrap();

        let cache = tmp.path().join("cache").join("abc");
        let presets = cache.join("presets").join("security");
        fs::create_dir_all(&presets).unwrap();
        fs::write(presets.join("script.sh"), "#!/bin/bash\n").unwrap();
        symlink(&secret, presets.join("gitleaks.toml")).unwrap();
        symlink(tmp.path(), presets.join("outside-dir")).unwrap();
        symlink("..", presets.join("loop")).unwrap();

        let sync = sync_in(&tmp, &logger);
        let files = sync.index_preset_files(&cache).unwrap();

        assert_eq!(files.len(), 1, "{files:?}");
        assert!(files.contains_key("security/script.sh"));
        let root = cache.canonicalize().unwrap();
        assert!(files.values().all(|p| p.starts_with(&root)));
    }

    #[test]
    fn index_ignores_symlinked_presets_dir() {
        let tmp = TempDir::new().unwrap();
        let logger = Logger::quiet();
        let elsewhere = tmp.path().join("elsewhere");
        fs::create_dir_all(elsewhere.join("security")).unwrap();
        fs::write(elsewhere.join("security/script.sh"), "x").unwrap();
        let cache = tmp.path().join("cache").join("abc");
        fs::create_dir_all(&cache).unwrap();
        symlink(&elsewhere, cache.join("presets")).unwrap();

        let files = sync_in(&tmp, &logger).index_preset_files(&cache).unwrap();
        assert!(files.is_empty());
    }

    #[test]
    fn index_caps_depth() {
        let tmp = TempDir::new().unwrap();
        let logger = Logger::quiet();
        let cache = tmp.path().join("cache").join("abc");
        let mut deep = cache.join("presets");
        for i in 0..=MAX_INDEX_DEPTH + 1 {
            deep = deep.join(format!("d{i}"));
        }
        fs::create_dir_all(&deep).unwrap();
        fs::write(deep.join("f"), "x").unwrap();

        let err = sync_in(&tmp, &logger)
            .index_preset_files(&cache)
            .unwrap_err();
        assert!(err.to_string().contains("deeper"));
    }

    fn tar_gz(build: impl FnOnce(&mut tar::Builder<Vec<u8>>)) -> Vec<u8> {
        let mut builder = tar::Builder::new(Vec::new());
        build(&mut builder);
        let tar_bytes = builder.into_inner().unwrap();
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        std::io::Write::write_all(&mut gz, &tar_bytes).unwrap();
        gz.finish().unwrap()
    }

    fn add_file(b: &mut tar::Builder<Vec<u8>>, path: &str, data: &[u8]) {
        let mut header = tar::Header::new_gnu();
        header.set_size(data.len() as u64);
        header.set_mode(0o644);
        header.set_entry_type(tar::EntryType::Regular);
        header.set_cksum();
        b.append_data(&mut header, path, data).unwrap();
    }

    #[test]
    fn extract_unpacks_regular_files_and_skips_links() {
        let tmp = TempDir::new().unwrap();
        let archive = tar_gz(|b| {
            add_file(b, "presets/security/script.sh", b"echo ok");
            let mut link = tar::Header::new_gnu();
            link.set_entry_type(tar::EntryType::Symlink);
            link.set_size(0);
            b.append_link(&mut link, "presets/security/leak", "/etc/hosts")
                .unwrap();
        });

        let dest = tmp.path().join("dest");
        fs::create_dir_all(&dest).unwrap();
        let skipped = extract_tar_gz(&archive[..], &dest, 1024, 10).unwrap();

        assert!(dest.join("presets/security/script.sh").is_file());
        assert!(fs::symlink_metadata(dest.join("presets/security/leak")).is_err());
        assert_eq!(skipped, vec!["presets/security/leak".to_string()]);
    }

    #[test]
    fn extract_rejects_oversized_content() {
        let tmp = TempDir::new().unwrap();
        let archive = tar_gz(|b| {
            add_file(b, "a", &[0u8; 600]);
            add_file(b, "b", &[0u8; 600]);
        });
        let err = extract_tar_gz(&archive[..], tmp.path(), 1000, 10).unwrap_err();
        assert!(err.to_string().contains("more than 1000 bytes"));
    }

    #[test]
    fn extract_rejects_too_many_entries() {
        let tmp = TempDir::new().unwrap();
        let archive = tar_gz(|b| {
            for i in 0..5 {
                add_file(b, &format!("f{i}"), b"x");
            }
        });
        let err = extract_tar_gz(&archive[..], tmp.path(), 1024, 3).unwrap_err();
        assert!(err.to_string().contains("more than 3 entries"));
    }

    #[test]
    fn credentials_prefer_agent_and_give_up() {
        let tmp = TempDir::new().unwrap();
        let cfg_path = tmp.path().join("gitconfig");
        fs::write(&cfg_path, "").unwrap();
        let mut handler = credentials_handler(move || git2::Config::open(&cfg_path));

        let cred = handler("ssh://git@host/r.git", Some("git"), CredentialType::SSH_KEY).unwrap();
        assert!(cred.has_username());
        // No helper configured in the isolated config: nothing to hand out.
        assert!(handler(
            "https://host/r.git",
            None,
            CredentialType::USER_PASS_PLAINTEXT
        )
        .is_err());
        assert!(handler("https://host/r.git", None, CredentialType::SSH_MEMORY).is_err());
        // Attempt cap reached: even a supported type is refused now.
        let err = handler("ssh://git@host/r.git", Some("git"), CredentialType::SSH_KEY)
            .err()
            .unwrap();
        assert!(err.message().contains("authentication failed"));
    }
}
