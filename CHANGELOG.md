# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.5.0] - 2026-12-11

Security hardening release. Several defaults change; see **Upgrading** below.

### Security
- Hooks no longer run code from the branch you have checked out. Dispatchers in `.git/hooks`
  (`core.hooksPath` is left unset, so moving the checkout no longer silently disables hooks)
  run `.mobhook/` only when its content matches a state you trusted; new `mobhook trust`
  command, which shows the full content diff (immune to `.gitattributes` tricks) before
  trusting. Every trusted state stays trusted per repository, so switching between reviewed
  branches needs no new trust; a branch without the hook file runs nothing.
- Untrusted `.mobhook/` fails closed for hooks that gate an action (`pre-commit`, `pre-push`,
  ...); `post-*`, `reference-transaction`, `pre-auto-gc` and `fsmonitor-watchman` only warn
  and run nothing, so git can no longer be wedged.
- `mobhook.yaml` is part of what you trust: `update`/`init`/`fetch` no longer auto-trust hooks
  generated from an untrusted config (a branch switching a step to `mode: warning` needs
  `mobhook trust`). A first `init` in a repo with custom hook files asks for `mobhook trust`
  instead of trusting them silently.
- Dispatchers call mobhook by an absolute, upgrade-stable path with absolute fallbacks; a
  relative `PATH` entry or a `mobhook` inside any work tree or the git dir of the repository
  (symlinks resolved) can no longer substitute a branch-supplied binary, and a pre-0.5.0
  mobhook found as a fallback is reported, not run.
- Deleting `.mobhook/<hook>` from an otherwise untrusted state no longer opens the gate;
  advisory hooks (`post-*`, `reference-transaction`, ...) never fail git on mobhook errors.
  Running git from inside `.git/` no longer skips the hooks (only bare repositories have none);
  a branch without `.mobhook/` prints one notice for gating hooks.
- `update` no longer auto-trusts deleted files, exec-bit changes, or a default preset config
  recreated over a customised trusted one. Review output escapes invisible Unicode (bidi)
  characters. `mobhook trust` refuses to run inside a hook (`MOBHOOK_IN_HOOK`). Private run
  copies are 0700 and stale ones are pruned.
- Hook steps run from a private, verified copy of `.mobhook/`, so a branch switch during a
  long hook cannot swap in unverified steps. Files over 8 MiB are refused.
- Preset config files (`gitleaks.toml`, `.mobsf`) that are an unmodified older bundled version
  are replaced on `update`/`init`/`fetch`, so 0.4.x projects stop running the vulnerable
  gitleaks config; a customised one is kept and reported by `doctor` until reviewed (new
  `mobhook diff-preset`; acknowledge with a first line `# mobhook: reviewed-against
  <version>`).
- Built-in preset scripts are restored on `update`, `init` and `fetch`, so a tampered or stale
  preset script no longer survives regeneration. Preset config files stay project-owned.
- `security` preset: custom gitleaks rules no longer replace gitleaks' built-in rules of the
  same id (generic API keys, passwords, tokens and private keys were undetected); rule ids are
  now `mobhook-*` and rules duplicated by the built-ins were removed.
- `security` preset: `--redact` now masks whole secrets. Capturing groups in three rules left
  the rest of the token in `gitleaks-report.json`.
- `security` preset: the allowlist is matched on repo-relative paths. A parent directory named
  e.g. `build/` or `test/` disabled the whole scan; `.gitleaksignore` fingerprints now match.
  Over-broad entries (Markdown, tests, lockfiles, SVG, keystores, unanchored build paths) were
  removed.
- `security` preset: scans the pushed commits (local) and the branch range plus tracked tree
  (CI) instead of the working tree; secrets added and later deleted are caught. Commits that
  add signing material are blocked, by name (`.jks`, `.keystore`, `.bks`, `.jceks`, `.p12`,
  `.pfx`, `.p8`, `.mobileprovision`, also with a `.b64`/`.base64`/`.txt`/`.zip`/`.gz`/`.bak`/
  `.old`/`.orig` suffix) or by content (Java KeyStore, JCEKS and PKCS#12 headers, raw or
  base64), whatever the file is called.
- `ci-security-scan.sh`: Python runs isolated (`-I`, outside the scanned repo), so a committed
  `pip/` or `sitecustomize.py` can no longer run code during the scanner install; gitleaks runs
  from a private copy re-verified before each run; paths that collide on case-insensitive file
  systems are each scanned; semgrep's version check and metrics are off.
- `security` preset: shallow CI clones are deepened (or the scan fails); secrets added inside
  octopus merges, and tags pointing at trees or blobs, are scanned; tree exports ignore
  `.gitattributes` (`working-tree-encoding`, `export-ignore`); committed `build/`, `.dart_tool/`
  and `.hook-reports/` content is no longer allowlisted.
- `ci-security-scan.sh` fails on secrets and signing material by default (it exited 0 unless
  `FAIL_ON_FINDINGS=1`), and on any scanner crash or unreadable report.
- The local hook fails when a scanner is missing instead of skipping the scan.
- Scanners in CI are pinned and verified: gitleaks 8.30.1 (archive and binary SHA-256, checked
  on every run), mobsfscan 1.2.0 and semgrep 1.172.0 installed into a private venv from a fully
  hashed lock (`pip --require-hashes`); no unpinned fallbacks, and pipx is no longer used.
- Reports no longer contain secrets, absolute paths, commit author names/emails, commit
  messages or raw source snippets; file names are escaped in logs.
- Remote rules: the cache is keyed by URL and ref and used only when it matches the pinned
  commit; a sync failure is an error (`--allow-bundled-fallback` to opt out); archive remotes
  require `remote.sha256`; `remote.ref` is validated; tokens in URL query strings or SSH user
  names are rejected; libgit2 connect/IO timeouts are set.
- Dependencies updated past RustSec advisories reported by `cargo audit`: RUSTSEC-2026-0544
  (`libz-sys`), RUSTSEC-2026-0538 (`quinn-udp`), RUSTSEC-2026-0649, -0650, -0659
  (`serde_json`), RUSTSEC-2026-0592 (`url`), and RUSTSEC-2026-0486 (`rustix`).
- Releases carry GitHub build-provenance attestations; `cross` and its images are pinned by
  commit and digest; the Rust toolchain is pinned; the Homebrew job verifies checksums against
  the ones the release job produced; release builds no longer use caches.

### Fixed
- `mobhook update` builds `.mobhook/` in a temporary directory and swaps it in, so a failed run
  no longer leaves hooks deleted; it no longer deletes custom hooks missing from the config.
- Every hook step receives git's full stdin (only the first step did).
- A missing or non-executable step script (exit 126/127) blocks in every mode.
- `core.hooksPath` write failures are errors; a different existing value is saved and restored
  by `mobhook remove`, which only unsets the value mobhook set.
- Symlinked step directories are refused; mobhook never changes file modes outside the repo.
- `mobhook init <path>` checks for a git repo before writing anything.
- Hook status output goes to stderr (it broke `fsmonitor-watchman`).
- `flutter-test` preset runs with `set -euo pipefail`.
- URL fragments (`#...`) are redacted in error messages.
- A repository path containing a newline no longer misplaces mobhook's state outside `.git`.

### Changed
- `security` preset (local hook): mobsfscan findings no longer block a push unless
  `FAIL_ON_FINDINGS=1`, matching CI.
- `scan-summary.json` `status` is now `pass`, `warn`, `fail` or `error` and always matches the
  exit code (non-blocking findings were reported as `fail`).
- `mobhook init` writes `mode: blocking` (was `warning`), matching the documented default.
- `MOBHOOK=0` only skips hooks (with one stderr line); it no longer disables the CLI.
- `mobhook doctor` exits 1 when it finds an issue, and checks that `gitleaks`, `mobsfscan`,
  `semgrep`, `jq` and `perl` (security preset) and `flutter` (flutter-test) are on `PATH` or in the
  directories the security hook appends (`/opt/homebrew/bin`, `/usr/local/bin`, `~/.local/bin`,
  or `MOBHOOK_EXTRA_TOOL_DIRS`), showing where each was found.
- Every command except `doctor` repairs a stale hook setup (outdated dispatchers, legacy
  `core.hooksPath`). With an untrusted `mobhook.yaml`, `init`/`update` add missing dispatchers
  (refusing until trusted, so a fresh clone's first push is gated) but never remove one or
  displace your own hooks; `doctor` then points at `mobhook trust`.
- Existing `.git/hooks` files and a previous `core.hooksPath` are backed up and restored by
  `mobhook remove` (kept as `<hook>.mobhook-backup` if another tool rewrote the hook since).
- Jenkins-specific behaviour and wording removed from the CI scan script.
- Dependencies updated to their latest compatible versions (`colored` 3, `clap` 4.6.10,
  `serde_json` 1.0.157, `flate2` 1.1.11, `bytes` 1.12.2, among others); unused `thiserror`
  removed. CI and release actions updated and pinned by commit; weekly audit failures open an
  issue.
- `SECURITY.md`: response timeline, coordinated disclosure, release verification.

### Removed
- Dead scanner auto-install code and the "auto-installed on first use" messages.

### Upgrading
- Run `mobhook update` once per clone to migrate from `core.hooksPath=.mobhook`, then commit
  the regenerated `.mobhook/`. Teammates run `mobhook trust` after pulling it.
- Customised `gitleaks.toml`/`.mobsf`: review with `mobhook diff-preset security`, then add
  the `# mobhook: reviewed-against <version>` first line (needed again after each upgrade).
- CI: the scan now fails on secrets; set `SECRET_SCAN_BLOCKING=false` only as a temporary
  opt-out. Runners need jq, curl, tar, perl, sha256sum or shasum, and Python 3.11–3.13 with venv
  (Linux with glibc ≥ 2.34, or macOS arm64; Intel macOS is not supported); pipx is no longer
  needed.
- Committed build outputs or report directories are now scanned: remove them from git or add
  reviewed `.gitleaksignore` entries.
- Regenerate `.gitleaksignore` entries that contain absolute paths.
- Config that used to be accepted and is now rejected: `.zip` remotes, query strings in
  `remote.url`, unsafe `remote.ref` values, step names equal to a hook type.

## [0.4.2] - 2026-10-30

### Security
- Updated vulnerable transitive dependencies flagged by RustSec in `Cargo.lock`: `rustls`
  0.23.46, `rustls-webpki` 0.103.16, `webpki-roots` 1.0.11 (TLS stack used for remote
  preset downloads), `quinn-proto` 0.11.19, `libz-sys` 1.1.31, and `tokio` 1.54.1.

### Fixed
- Security preset: `ci-security-scan.sh` computed `OVERALL_SEVERITY` by feeding two JSON
  documents to one `jq` call, so any failing scan reported `high`. It now reports `none`,
  `low`, `medium`, `high` or `critical` from the findings (any gitleaks finding, a mobsfscan
  ERROR/HIGH, an unknown severity or a tool crash still report `high`). `scan-summary.json`
  keys, `status`, exit codes and `FAIL_ON_FINDINGS` are unchanged; consumers that assumed
  `high` for every failing scan should be checked.

### Added
- CI `audit` job: `cargo audit` (pinned `cargo-audit`, read-only token) on pull requests,
  pushes to `main` and weekly; fails on RustSec vulnerabilities, warns on unmaintained or
  yanked crates.

### Changed
- Dependencies: `anyhow` 1.0.104, `bytes` 1.12.1, `regex` 1.13.1, `flate2` 1.1.10.
- `SECURITY.md` now points to GitHub private vulnerability reporting; README documents
  `mode` fallback behavior.

## [0.4.1] - 2026-10-30

### Changed
- Dependencies: `git2` 0.19 -> 0.21, `sha2` 0.10 -> 0.11, `dirs` 6 -> 7, `serde` 1.0.229,
  `thiserror` 2.0.21. `git2` 0.21 has no default features, so `https` and `ssh` are now
  enabled explicitly (a test fails if libgit2 lacks either transport). No behavior change
  for users; the remote cache directory names are unchanged (pinned by a test).
- Release workflow actions bumped (all still pinned to commit SHAs): `checkout` 7.0.1,
  `upload-artifact` 7.0.2, `download-artifact` 8.0.2, `action-gh-release` 3.0.3.
  `download-artifact` now errors on an artifact digest mismatch (previously a warning).

## [0.4.0] - 2026-10-29

### Changed (breaking)
- Configs that previously loaded are now rejected: unknown `hooks:` keys (only the 18
  standard client-side git hook names are accepted), step names that are not
  `[a-z0-9-]` (lowercase, no leading/trailing hyphen), an invalid per-entry `mode`,
  remotes that are not `https://`, `ssh://` or `user@host:path`, and URLs with embedded
  credentials. Run `mobhook update` afterwards to regenerate hooks.
- `init`, `update` and `list` no longer contact the remote; only `fetch` syncs it.
- Generated hook scripts are quoted differently and honour `MOBHOOK=0`; run
  `mobhook update` to regenerate them.
- The security preset scripts now block on a gitleaks crash, an unusable report or a
  mobsfscan failure, require `jq`, and write reports with mode 600. Tracked `.env`,
  `google-services.json` and similar files now produce findings.
- Bare-number tags (e.g. `0.1.0`) no longer start a release.

### Security
- Hook keys and step names are validated and single-quoted in generated scripts,
  preventing path traversal and shell injection from `mobhook.yaml`.
- Remote presets: https/ssh only, credentials in URLs rejected and redacted in logs,
  symlinks skipped, download and extraction size caps, no fallback to a shared `/tmp`.
  `remote.ref` may be pinned to a commit SHA (a mutable ref only warns).
- The gitleaks auto-install is pinned and verified by SHA-256; custom hooks are backed
  up to a private temp directory.
- The security preset secret gate no longer fails open (gitleaks' own exit code is used),
  temp files use `mktemp` with trap cleanup, `--redact` is on, and raw secret values are
  no longer printed. `FAIL_ON_FINDINGS=1` makes the CI scan exit non-zero.
- Prerelease tags (e.g. `v0.5.0-rc.1`) publish a GitHub prerelease and no longer update
  the Homebrew formula.
- Release workflow now triggers only on strict `vMAJOR.MINOR.PATCH[-prerelease]` tags;
  bare-number tags (e.g. `0.1.0`) no longer start a release.
- New `verify` job runs first: validates the tag (strict SemVer), checks it equals the
  `Cargo.toml` version, requires the tagged commit to be reachable from `origin/main`,
  and runs `cargo test --locked`. Build, release and Homebrew jobs depend on it.
- Least-privilege workflow permissions: `contents: read` by default, `contents: write`
  only on the release job. `ci.yml` gained `permissions: contents: read`.
- Third-party GitHub Actions pinned to full commit SHAs; `cross` installed with
  `--locked` at a fixed tag. Added Dependabot (weekly) for GitHub Actions and Cargo.
- Release builds and CI use `--locked`.
- Releases publish a `SHA256SUMS` asset computed from the built artifacts; the Homebrew
  job verifies downloaded assets against it.
- Homebrew formula is rendered by `.github/scripts/render-formula.sh`, which validates
  the version and checksums, and the tap is pushed without persisting the token in
  `.git/config`. Formula `test do` now asserts the version in `mobhook --version`.
- Checkouts no longer persist credentials.
- Workflow `run:` steps no longer interpolate event data directly.

### Added
- `SECURITY.md`: private reporting section (contact is a placeholder) and supported versions.
- Regression tests for the release scripts and workflows (`tests/release_scripts_test.rs`).

### Changed
- `.gitignore` now excludes `.DS_Store`, `.env*`, key/certificate files,
  Firebase config files and `.hook-reports/`.

## [0.3.0] - 2026-05-28

### Added
- Bundle `ci-security-scan.sh` from darthook into the security preset.

## [0.2.0] - 2026-05-28

### Changed
- Switch config format from TOML to YAML (`mobhook.yaml`).
- Bump version to 0.2.0.

## [0.1.1] - 2026-05-26

### Added
- CI: automatically update the Homebrew tap on release.

## [0.1.0] - 2026-05-22

### Added
- Initial release: CLI skeleton, colored terminal logger, config parser with per-entry
  mode overrides, trait-based preset system with embedded security and flutter-test
  presets, remote sync (git2 clone/pull with HTTP tarball fallback), tool management
  (gitleaks auto-download, mobsfscan pipx auto-install), hook manager with bash script
  generation and `.mobhook/` lifecycle, and the commands `init`, `update`, `create`,
  `fetch`, `list`, `remove`, `doctor`.
- Public repo files: LICENSE, README, CI/CD, contributing guide, security policy.

### Fixed
- Use rustls-tls (no OpenSSL) and fix clippy warnings.
- Add `vendored-openssl` to git2 for cross-platform builds.

[Unreleased]: https://github.com/iqbal-mekari/mobhook/compare/v0.5.0...HEAD
[0.5.0]: https://github.com/iqbal-mekari/mobhook/compare/v0.4.2...v0.5.0
[0.4.2]: https://github.com/iqbal-mekari/mobhook/compare/v0.4.1...v0.4.2
[0.4.1]: https://github.com/iqbal-mekari/mobhook/compare/v0.4.0...v0.4.1
[0.4.0]: https://github.com/iqbal-mekari/mobhook/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/iqbal-mekari/mobhook/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/iqbal-mekari/mobhook/compare/v0.1.1...v0.2.0
[0.1.1]: https://github.com/iqbal-mekari/mobhook/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/iqbal-mekari/mobhook/releases/tag/v0.1.0
