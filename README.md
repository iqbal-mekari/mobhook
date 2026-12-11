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

`mobhook` must be on the `PATH` of every program that runs git (terminal, IDE, GUI git clients): the hooks call it, and fail closed with an install hint when it is missing.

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

A teammate who clones the repo runs `mobhook init` once. After that, whenever `.mobhook/` changes (a pull, a branch checkout, your own edit), run `mobhook trust` to review and approve it — see [Trust model](#trust-model).

## Commands

| Command | Description |
|---------|-------------|
| `mobhook init [--force] [path]` | Create `mobhook.yaml`, set up `.mobhook/`, install the hook dispatchers and set `core.hooksPath` (no network) |
| `mobhook update` | Regenerate `.mobhook/` from `mobhook.yaml`; restores built-in preset scripts (no network) |
| `mobhook create <name>` | Scaffold a custom hook |
| `mobhook fetch <preset> [--allow-bundled-fallback]` | Install or refresh a preset; the only command that syncs `remote` rules. With `remote` set, a sync failure is an error unless `--allow-bundled-fallback` is given |
| `mobhook list` | Show available/installed presets and custom hooks (local only) |
| `mobhook trust [--yes]` | Show what changed in `.mobhook/` since you last trusted it, then trust the current content |
| `mobhook remove` | Remove mobhook from the project and restore any previous `core.hooksPath` |
| `mobhook doctor` | Check tools, configuration, dispatchers and trust; exits 1 when it finds an issue |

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

- `core.hooksPath` points to small dispatchers in your git directory (`<git-common-dir>/mobhook/hooks`), outside the tracked tree. mobhook writes them; a branch cannot change them.
- Before running a hook, the dispatcher checks `.mobhook/` (every file's path, exec bit and SHA-256) against the manifest you trusted, stored per worktree in your git directory. Any difference — a changed, added or removed file, or a symlink — and the hook refuses to run, lists the paths, and exits 1.
- Review the listed paths (`git diff`, `git log -p -- .mobhook/`), then run `mobhook trust`.
- `init`, `update` and `fetch` trust only content mobhook wrote itself (generated hooks, bundled preset files). Custom hook scripts and remote-synced files always need `mobhook trust`.
- Existing projects that used `core.hooksPath=.mobhook` are migrated by `mobhook init` or `mobhook update`; the content already in place becomes the trusted baseline.

Limits: trust covers files under `.mobhook/` only, not other repo files a step calls.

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

Preset scripts (`*.sh`) are restored from the bundled version on every `update`, `init` and `fetch`; do not edit them. Preset config files (`gitleaks.toml`, `.mobsf`) belong to your project: they are written only when missing, so you can tune them.

## Security preset

**Local hook (`.mobhook/security/script.sh`)**

- Scans the commits being pushed (`gitleaks git` over the pushed range), so a secret added and later deleted on the branch is still caught, and git-ignored local files such as `.env` are not scanned.
- Blocks pushing signing material: `.jks`, `.keystore`, `.p12`, `.pfx`, `.p8`, `.mobileprovision`.
- Requires `gitleaks`, `mobsfscan` and `semgrep` on `PATH`; a missing scanner blocks the push and prints the install command. The hook never installs anything. `MOBHOOK_ALLOW_MISSING_SCANNERS=1` downgrades a missing scanner to a warning.
- Run manually, it scans `origin/<default branch>..HEAD` (`BASE_BRANCH` overrides the base).
- False positive: add its fingerprint (`file:rule:line`, repo-relative) as one line in `.gitleaksignore` at the repo root and commit it.

**CI (`.mobhook/security/ci-security-scan.sh`)**

- Scans the branch's commits (`BASE_BRANCH..HEAD`) and the tracked tree, with pinned, checksum-verified scanner versions installed into a private cache.
- Fails on any gitleaks or signing-material finding, and on any scanner error. mobsfscan findings are reported but do not fail unless `FAIL_ON_FINDINGS=1`.
- Writes JSON reports to `.hook-reports/` (secrets, author emails and raw source snippets are stripped). Keep them as CI artifacts.
- Needs on the runner: git, jq, curl, tar, `sha256sum` or `shasum`, pipx, and Python 3.11–3.13.

| Variable | Effect |
|----------|--------|
| `BASE_BRANCH` | Base of the scanned range (default: `BITBUCKET_PR_DESTINATION_BRANCH`, then `main`) |
| `SCAN_RANGE_OPTIONAL=1` | If the base cannot be resolved, scan only the tree instead of failing |
| `SECRET_SCAN_BLOCKING=false` | Report gitleaks/signing findings without failing (only `false`/`0`/`no`/`off` count) |
| `FAIL_ON_FINDINGS=1` | Also fail on mobsfscan findings |
| `CONFIG_DIR` | Directory with `gitleaks.toml` and `.mobsf` to use instead of the repo's copy (e.g. a central, read-only config) |
| `SECURITY_TOOLS_DIR` | Scanner cache (default `${XDG_CACHE_HOME:-$HOME/.cache}/mobhook-security`) |
| `SECURITY_PYTHON` | Python 3.11–3.13 interpreter for the pipx installs |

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

1. `mobhook init` creates `.mobhook/`, installs dispatchers in your git directory and points `core.hooksPath` at them (a different existing `core.hooksPath` is saved and restored by `mobhook remove`)
2. Preset folders are installed into `.mobhook/`
3. A combined bash script is generated per hook type in `.mobhook/`
4. Commit `.mobhook/` to share it with your team; each developer's dispatcher runs it only after `mobhook trust`

Upgrading from 0.4.x: run `mobhook update` once per clone to migrate to the dispatchers, then commit the regenerated `.mobhook/`. Regenerate any `.gitleaksignore` entries that contain absolute paths.

## Skipping Hooks

```bash
git push --no-verify          # skip for one operation
export MOBHOOK=0              # skip all hooks (prints one line on stderr)
```

## License

MIT — see [LICENSE](LICENSE).
