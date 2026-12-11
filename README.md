# mobhook

Mobile-first git hooks manager — like [Husky](https://github.com/typicode/husky), but for mobile devs. Manage hooks, pull rules from a remote repo, and run security scans with a single CLI.

## Features

- **Single-binary install** — `brew install mobhook`. The CLI needs no SDK or runtime; the `security` preset needs its scanners installed (see [Security preset](#security-preset)).
- **Built-in security scanning** — [gitleaks](https://github.com/gitleaks/gitleaks) (secrets), [mobsfscan](https://github.com/MobSF/mobsfscan) (mobile security patterns) and a signing-material check, on the commits you push and in CI
- **Trusted hooks** — hooks only run `.mobhook/` content you have trusted, so checking out someone else's branch cannot run their hook code
- **Preset-based hooks** — Install ready-made presets or create custom hooks
- **Remote rule sync** — Centralize hook rules in a git repo, pinned to a commit, pulled in by `mobhook fetch`
- **Ordered execution** — Control step order and per-step blocking/warning mode
- **Kill switch** — `MOBHOOK=0` skips all hooks

## Installation

### Homebrew (recommended)

```bash
brew tap iqbal-mekari/mobhook
brew install mobhook
```

The hooks call `mobhook` by its absolute install path (for Homebrew, the stable `bin/mobhook` link), so GUI git clients with a minimal `PATH` work too. If the binary is gone, hooks fail closed with an install hint; `mobhook update` rewrites the path.

### From source

```bash
git clone https://github.com/iqbal-mekari/mobhook.git
cd mobhook
cargo install --locked --path .
```

### Verify a release

Release archives carry SHA-256 checksums and GitHub build-provenance attestations. See [SECURITY.md](SECURITY.md#release-integrity) for `gh attestation verify`.

## Quick Start

```bash
# 1. Initialize — creates mobhook.yaml and .mobhook/, installs the hook dispatchers
mobhook init

# 2. Edit mobhook.yaml to configure your hooks

# 3. Apply changes
mobhook update

# 4. Commit mobhook.yaml and .mobhook/ to share them with your team
```

A teammate who clones the repo runs `mobhook init` once (and `mobhook trust` if the repo has custom hooks). After that, whenever `.mobhook/` or `mobhook.yaml` changes to content you have not trusted before (a pull, a new branch, your own edit), hooks refuse until you run `mobhook trust` — see [Trust model](#trust-model).

## Commands

| Command | Description |
|---------|-------------|
| `mobhook init [--force] [path]` | Create `mobhook.yaml`, set up `.mobhook/` and install the hook dispatchers in `.git/hooks` (no network) |
| `mobhook update` | Regenerate `.mobhook/` from `mobhook.yaml`; restores built-in preset scripts and replaces never-customised older preset configs (no network) |
| `mobhook create <name>` | Scaffold a custom hook |
| `mobhook fetch <preset> [--allow-bundled-fallback]` | Install or refresh a preset; the only command that syncs `remote` rules. With `remote` set, a sync failure is an error unless `--allow-bundled-fallback` is given |
| `mobhook list` | Show available/installed presets and custom hooks (local only) |
| `mobhook trust [--yes]` | Show the full content diff of `.mobhook/` and `mobhook.yaml` since you last trusted them, then trust the current content |
| `mobhook diff-preset <preset>` | Show how your preset config files (`gitleaks.toml`, `.mobsf`) differ from the current bundled defaults |
| `mobhook remove` | Remove mobhook from the project; restores any `.git/hooks` files and `core.hooksPath` it replaced |
| `mobhook doctor` | Check configuration, dispatchers, trust, preset configs and required tools; exits 1 when it finds an issue |

Every command except `doctor` (read-only) also repairs a stale hook setup, e.g. an outdated dispatcher or a legacy `core.hooksPath`. Only `init`/`update` add dispatchers; they are removed (and user hooks moved aside) only according to a trusted `mobhook.yaml`.

## Configuration

`mobhook.yaml` in your project root:

```yaml
# Global mode: "blocking" (default, abort on failure) or "warning" (continue)
mode: blocking

# Optional: rules fetched by `mobhook fetch` from a remote git repo
remote:
  url: https://github.com/your-org/hook-rules.git
  ref: 0123456789abcdef0123456789abcdef01234567   # full commit SHA (recommended); a branch or tag works but warns
  # sha256: <64 hex>   # required when url is a .tar.gz/.tgz archive

# Hook definitions: each key is a git hook type
hooks:
  pre-push:
    order:
      - security         # short form, inherits global mode
      - name: flutter-test
        mode: warning    # per-step override
  pre-commit:
    order: []
```

`mode` also accepts `block` / `warn` as aliases. In every mode, a step whose script is missing or not executable (exit 126/127) blocks.

## Trust model

`.mobhook/` is committed, so its content comes from whoever wrote the branch you have checked out. To keep `git checkout <someone's branch>` from running their code on your machine:

- mobhook installs small dispatchers into git's own hooks directory (`<git-common-dir>/hooks`, i.e. `.git/hooks`) and leaves `core.hooksPath` unset. They are outside the tracked tree, shared by linked worktrees, and keep working if you move the checkout. Existing files there (and an existing `core.hooksPath`) are backed up and restored by `mobhook remove`; if another tool rewrote a hook in the meantime, your earlier one is kept next to it as `<hook>.mobhook-backup`. With an untrusted `mobhook.yaml`, `init`/`update` still add dispatchers where no hook file exists (they refuse until you trust, so a fresh clone is gated from its first push), but dispatchers are removed and user hooks moved aside only from a trusted `mobhook.yaml`, so an untrusted branch config cannot switch a gate off.
- Each dispatcher calls mobhook by an absolute path recorded at install time (the stable Homebrew/`cargo install` path, not a versioned one), then `/opt/homebrew/bin`, `/usr/local/bin`, `~/.cargo/bin` and absolute `PATH` entries. Relative `PATH` entries, any `mobhook` that (with symlinks resolved) lies inside one of the repository's work trees or its git directory, and mobhook older than 0.5.0 are never used (the latter is reported as "mobhook >= 0.5.0 required"). `init`/`update` refuse to run from a `mobhook` inside the repository. GUI git clients therefore work without `mobhook` on their `PATH`.
- Before a hook runs, mobhook copies `.mobhook/` to a private directory while hashing every file (path, exec bit, SHA-256), and runs the copy only if that exact state is one you trusted. Every state you trusted stays trusted, so switching between reviewed branches needs no new trust. A branch with no `.mobhook/` at all runs nothing (gating hooks print one notice), a trusted state without `.mobhook/<hook>` runs nothing; deleting a hook file from an untrusted state does not open the gate. Running git from inside `.git/` still runs the work tree's hooks; only a bare repository has none. Steps run from the work tree root and get `MOBHOOK_IN_HOOK=1`; `mobhook trust` refuses to run inside a hook.
- If the state is not trusted, hooks that gate an action (`pre-commit`, `commit-msg`, `pre-push`, `pre-merge-commit`, `prepare-commit-msg`, `pre-rebase`, `applypatch-msg`, `pre-applypatch`, `sendemail-validate`) refuse and exit 1. The other hooks (`post-*`, `reference-transaction`, `pre-auto-gc`, `fsmonitor-watchman`) print a warning, run nothing, and never block git, also when mobhook itself hits an error.
- `mobhook trust` prints the content diff itself (ignoring `.gitattributes`, textconv and external diff drivers, showing control and invisible Unicode characters such as bidi overrides as `<U+XXXX>`, and warning about any attributes on these paths), then asks for confirmation (`--yes` when non-interactive).
- `mobhook.yaml` is trusted too. `init`, `update`, `fetch` and `create` trust their own output (generated hooks, bundled preset files) only when the `mobhook.yaml` they read is trusted and every other file matches what you trusted (content and exec bit; deleted files count too, and a project-owned preset config that mobhook recreates over a customised trusted one needs review); otherwise they show what changed and ask you to run `mobhook trust`. Custom hook scripts and remote-synced files always need `mobhook trust`.
- First setup: a fresh `mobhook init` trusts the generated content automatically. If the repo already contains custom or remote-synced hook files (e.g. a fresh clone), the dispatchers are installed but refuse until you run `mobhook trust`.
- Files larger than 8 MiB, symlinks and special files in `.mobhook/` are never trusted.

Limits: trust covers `.mobhook/` and `mobhook.yaml` only, not other repo files a step calls. Steps run from the private copy, so a custom script must locate repo files with `git rev-parse --show-toplevel`, not relative to its own path.

## Security & validation rules

`mobhook.yaml` is validated on every command that loads it (`init`, `update`, `fetch`, `list`, `doctor`):

- **Hook types** must be a client-side git hook: `applypatch-msg`, `pre-applypatch`, `post-applypatch`, `pre-commit`, `pre-merge-commit`, `prepare-commit-msg`, `commit-msg`, `post-commit`, `pre-rebase`, `post-checkout`, `post-merge`, `pre-push`, `pre-auto-gc`, `post-rewrite`, `sendemail-validate`, `fsmonitor-watchman`, `post-index-change`, `reference-transaction`. Anything else is rejected.
- **Step and hook names** (`order` entries, `mobhook create <name>`) match `^[a-z0-9]([a-z0-9\-]*[a-z0-9])?$`: lowercase letters, digits and inner hyphens (e.g. `lint-check`). A step may not be named after a hook type, and every referenced step needs a `script.sh`.
- **`remote.url`** must be `https://...`, `ssh://...` or scp-style `user@host:path`. `http://`, `git://`, `file://`, local paths and `.zip` archives are rejected.
- **No credentials in URLs.** A password, a user or token in an `https://` URL, a query string or fragment, or an SSH user that looks like a token is rejected. Use a git credential helper (`git config credential.helper`) for `https://` or an SSH key in `ssh-agent` for `ssh://`.
- **`remote.ref`** must be a full commit SHA or a plain branch/tag name. Pin a full SHA: the synced rules are then verified against it. A branch or tag works but warns that it can move.
- **Archive remotes** (`.tar.gz`/`.tgz`) need `remote.sha256`; the download is verified against it.
- **Invalid `mode`:** an unrecognised top-level `mode` falls back to `blocking` (fail-safe); an unrecognised per-step `mode` is an error.
- **`MOBHOOK=0`** makes the hooks skip, with one line on stderr. It does not affect the CLI.

## Built-in Presets

| Preset | What it does |
|--------|-------------|
| `security` | gitleaks (secrets) + mobsfscan (mobile security patterns) + signing-material check |
| `flutter-test` | Runs `flutter test` |

Preset scripts (`*.sh`) are restored from the bundled version on every `update`, `init` and `fetch`; do not edit them. Preset config files (`gitleaks.toml`, `.mobsf`) belong to your project, so you can tune them. A config that is an unmodified older bundled version is replaced with the current one. A customised config is kept, and `mobhook doctor` reports it until you review it against the current default (`mobhook diff-preset security`) and mark it with a first line `# mobhook: reviewed-against <version>`.

## Security preset

**Local hook (`.mobhook/security/script.sh`)**

- Scans the commits being pushed (`gitleaks git` over the pushed range), so a secret added and later deleted on the branch is still caught, and git-ignored local files such as `.env` are not scanned.
- Blocks pushing signing material, by name (`.jks`, `.keystore`, `.bks`, `.jceks`, `.p12`, `.pfx`, `.p8`, `.mobileprovision`, also with a `.b64`/`.base64`/`.txt`/`.zip`/`.gz`/`.bak`/`.old`/`.orig` suffix) and by content (Java KeyStore, JCEKS and PKCS#12 headers, raw or base64), whatever the file is called.
- Also scans a pushed tag that points directly at a tree or blob, and runs mobsfscan on the pushed commit's files, not the working tree.
- mobsfscan findings are reported as warnings and block the push only with `FAIL_ON_FINDINGS=1` (same as CI); a mobsfscan error always blocks.
- Requires `gitleaks`, `mobsfscan`, `semgrep`, `jq` and `perl` on `PATH` (or in `/opt/homebrew/bin`, `/usr/local/bin`, `~/.local/bin`; `MOBHOOK_EXTRA_TOOL_DIRS` overrides that list); a missing scanner blocks the push and prints the install command. The hook never installs anything. `MOBHOOK_ALLOW_MISSING_SCANNERS=1` downgrades a missing scanner to a warning.
- Run manually, it scans `origin/<default branch>..HEAD` (`BASE_BRANCH` overrides the base).
- False positive: add its fingerprint (`file:rule:line`, repo-relative) as one line in `.gitleaksignore` at the repo root and commit it.

**CI (`.mobhook/security/ci-security-scan.sh`)**

- Scans the branch's commits (`BASE_BRANCH..HEAD`) and the tracked tree, with pinned, checksum-verified scanner versions installed into a private cache.
- Fails on any gitleaks or signing-material finding, and on any scanner error. mobsfscan findings are reported but do not fail unless `FAIL_ON_FINDINGS=1`.
- Writes JSON reports to `.hook-reports/` (secrets, commit authors and messages, and raw source snippets are stripped). Keep them as CI artifacts. `scan-summary.json` `status` matches the exit code: `pass` (no findings), `warn` (findings that do not fail this run), `fail` (blocking findings), `error` (scanner error or aborted run).
- Python runs isolated (`-I`, outside the scanned repo), and gitleaks runs from a private copy re-verified before each run, so files committed in the scanned repo cannot change the scanners.
- A shallow clone is deepened until the whole `BASE_BRANCH..HEAD` range is present; if that fails, the scan fails. `clone: depth: full` avoids the extra fetches.
- The tree is exported as stored in git, ignoring `.gitattributes` (`working-tree-encoding`, `export-ignore`).
- gitleaks in the scanner cache is re-verified by SHA-256 on every run; the Python venv is not. Do not share `SECURITY_TOOLS_DIR` between pipelines of different trust (e.g. untrusted PR builds and release builds).
- Needs on the runner: git, jq, curl, tar, perl, `sha256sum` or `shasum`, and Python 3.11–3.13 with the `venv` module (Debian/Ubuntu: `python3-venv`). Supported runners: Linux x86_64/arm64 with glibc ≥ 2.34, and macOS arm64 (not Intel macOS).

| Variable | Effect |
|----------|--------|
| `BASE_BRANCH` | Base of the scanned range (default: `BITBUCKET_PR_DESTINATION_BRANCH`, then `main`) |
| `SCAN_RANGE_OPTIONAL=1` | If the base cannot be resolved, scan only the tree instead of failing |
| `SECRET_SCAN_BLOCKING=false` | Report gitleaks/signing findings without failing (only `false`/`0`/`no`/`off` count) |
| `FAIL_ON_FINDINGS=1` | Also fail on mobsfscan findings |
| `CONFIG_DIR` | Directory with `gitleaks.toml` and `.mobsf` to use instead of the repo's copy (e.g. a central, read-only config) |
| `SECURITY_TOOLS_DIR` | Scanner cache (default `${XDG_CACHE_HOME:-$HOME/.cache}/mobhook-security`) |
| `SECURITY_PYTHON` | Python 3.11–3.13 interpreter used to create the scanner venv |

Example Bitbucket Pipelines step:

```yaml
- step:
    name: Security Scan (mobhook)
    clone:
      depth: full
    script:
      - .mobhook/security/ci-security-scan.sh
    artifacts:
      - .hook-reports/*.json
```

In CI the scan runs from the repo's own `.mobhook/security/`, so a pull request can change its config. Protect `.mobhook/`, `mobhook.yaml`, `.gitleaksignore` and `.gitattributes` with code-owner review, or point `CONFIG_DIR` at a config the pull request cannot change.

## Custom Hooks

```bash
# Create a custom hook
mobhook create lint-check

# Edit .mobhook/lint-check/script.sh with your logic

# Add to mobhook.yaml:
# hooks:
#   pre-commit:
#     order:
#       - lint-check

# Apply, then trust your own script
mobhook update
mobhook trust
```

Every step receives git's hook arguments and the same full stdin (for `pre-push`, the list of refs being pushed). Status output goes to stderr.

## How It Works

1. `mobhook init` creates `.mobhook/` and installs a dispatcher per configured hook type in `.git/hooks`
2. Preset folders are installed into `.mobhook/`
3. A combined bash script is generated per hook type in `.mobhook/`
4. Commit `mobhook.yaml` and `.mobhook/` to share them; each developer's dispatcher runs them only after the content is trusted (`mobhook trust`)

Upgrading from 0.4.x: run `mobhook update` once per clone. It moves the hooks to `.git/hooks`, removes `core.hooksPath=.mobhook`, and replaces preset config files that are an unmodified older bundled version. If the repo has custom hooks, run `mobhook trust` after reviewing them. If you customised `gitleaks.toml` or `.mobsf`, `mobhook doctor` reports it: compare with `mobhook diff-preset security`, then mark the file as reviewed by making its first line `# mobhook: reviewed-against <mobhook version>`. Regenerate any `.gitleaksignore` entries that contain absolute paths.

## Skipping Hooks

```bash
git push --no-verify          # skip for one operation
export MOBHOOK=0              # skip all hooks (prints one line on stderr)
```

## License

MIT — see [LICENSE](LICENSE).
