#!/bin/bash
# =============================================================================
# CI Security Scan
# =============================================================================
# Runs, against the COMMITTED code of the checkout:
#   1. gitleaks over the commit range BASE..HEAD (history: catches a secret
#      that was added and later deleted, and secrets added in merge commits)
#   2. gitleaks over the tracked tree of HEAD (catches pre-existing secrets)
#   3. a signing-material check: keystores/certificates/provisioning profiles
#      added in BASE..HEAD or tracked in HEAD
#   4. mobsfscan (mobile security patterns) over the tracked tree of HEAD
# Untracked and gitignored files (local .env, build outputs) are never scanned.
#
# Usage (from the repository root, e.g. a Bitbucket Pipelines step):
#   .mobhook/<hook>.d/security/ci-security-scan.sh
#
# Exit status:
#   1  a scanner crashed or produced an unusable report, the tools could not
#      be installed/verified, or the base branch could not be resolved: ALWAYS
#   1  gitleaks or signing-material findings, unless SECRET_SCAN_BLOCKING=false
#   1  mobsfscan findings, only when FAIL_ON_FINDINGS=1
#   0  otherwise
#
# Environment:
#   SCAN_DIR               repository to scan (default: git top level of $PWD)
#   BASE_BRANCH            branch the range starts from (default:
#                          $BITBUCKET_PR_DESTINATION_BRANCH, else main); it is
#                          fetched from origin when missing locally
#   SCAN_RANGE_OPTIONAL=1  if the base branch cannot be resolved, scan only the
#                          tracked tree instead of failing
#   SECRET_SCAN_BLOCKING=false  report gitleaks/signing findings without
#                          failing (scanner errors still fail)
#   FAIL_ON_FINDINGS=1     also fail on mobsfscan findings (default: report only)
#   CONFIG_DIR             directory holding gitleaks.toml and .mobsf
#                          (default: this script's directory, in the repo)
#   SECURITY_TOOLS_DIR     tool cache (default:
#                          ${XDG_CACHE_HOME:-$HOME/.cache}/mobhook-security)
#   SECURITY_PYTHON        Python 3.11-3.13 interpreter for the pipx installs
#                          (default: pyenv, then python3.13/3.12/3.11/python3)
#   PROJECT_NAME, BRANCH_NAME, COMMIT_SHA  labels for scan-summary.json
#
# Output (.hook-reports/, mode 600; paths in them are repo-relative):
#   gitleaks-report.json    findings; Secret/Match/Line and author name/email
#                           are removed
#   signing-files.json      signing-material file names found
#   mobsfscan-report.json   findings; matched source text (match_string) removed
#   scan-summary.json       machine-readable summary (status "error" when the
#                           run aborted before finishing)
#
# Gate integrity (residual risk): by default the config files live in the
# scanned repository, so a change under review can also weaken its own gate
# (edit gitleaks.toml/.mobsf, or add .gitleaksignore entries). In CI, point
# CONFIG_DIR at a central read-only copy, and require code-owner review for
# .mobhook/** and .gitleaksignore. The repo's .gitleaksignore is honoured in
# either case.
# =============================================================================
set -euo pipefail
umask 077

# ─── Pinned scanner versions ────────────────────────────────────────────────
# The only scanner versions this script runs. Bump them in a reviewed change,
# from the real sources: https://github.com/gitleaks/gitleaks/releases,
# https://pypi.org/project/semgrep/ and https://pypi.org/project/mobsfscan/.

GITLEAKS_VERSION="8.30.1"
# SHA-256 of gitleaks_<version>_<os>_<arch>.tar.gz, copied from
# https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_checksums.txt
GITLEAKS_SHA256_DARWIN_ARM64="b40ab0ae55c505963e365f271a8d3846efbc170aa17f2607f13df610a9aeb6a5"
GITLEAKS_SHA256_DARWIN_X64="dfe101a4db2255fc85120ac7f3d25e4342c3c20cf749f2c20a18081af1952709"
GITLEAKS_SHA256_LINUX_ARM64="e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080"
GITLEAKS_SHA256_LINUX_X64="551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb"

# mobsfscan 1.2.0 requires exactly semgrep==1.172.0 and runs the `semgrep` on
# PATH, so the two are bumped together. Both declare Requires-Python >=3.10;
# the installs use 3.11-3.13 (no 3.15 wheels exist for the pinned
# ruamel.yaml.clib, so pipx's default Python cannot be trusted to work).
MOBSFSCAN_VERSION="1.2.0"
SEMGREP_VERSION="1.172.0"
SUPPORTED_PYTHON_MINORS="3.13 3.12 3.11"

# ─── Environment ────────────────────────────────────────────────────────────

fatal() {
    echo "[FATAL] $*" >&2
    exit 1
}

command -v git >/dev/null 2>&1 || fatal "git is required but not installed."
command -v jq >/dev/null 2>&1 || fatal "jq is required (to read the scan reports) but not installed. Preinstall it on this machine."

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
SCAN_DIR="${SCAN_DIR:-$(git rev-parse --show-toplevel 2>/dev/null || pwd)}"
# Physical paths (pwd -P) so in-repo/central config detection and path
# stripping also work through symlinks (e.g. macOS /var -> /private/var)
SCAN_DIR="$(cd "$SCAN_DIR" && pwd -P)" || fatal "SCAN_DIR does not exist."
git -C "$SCAN_DIR" rev-parse -q --verify 'HEAD^{commit}' >/dev/null 2>&1 \
    || fatal "SCAN_DIR is not a git checkout with a HEAD commit."

PROJECT_NAME="${PROJECT_NAME:-${BITBUCKET_REPO_SLUG:-$(basename "$SCAN_DIR")}}"
BRANCH_NAME="${BRANCH_NAME:-${BITBUCKET_BRANCH:-$(git -C "$SCAN_DIR" branch --show-current 2>/dev/null || true)}}"
BRANCH_NAME="${BRANCH_NAME:-unknown}"
COMMIT_SHA="${COMMIT_SHA:-${BITBUCKET_COMMIT:-$(git -C "$SCAN_DIR" rev-parse --short HEAD 2>/dev/null || echo "unknown")}}"
BASE_BRANCH="${BASE_BRANCH:-${BITBUCKET_PR_DESTINATION_BRANCH:-main}}"

is_true() {
    case "$(printf '%s' "${1:-}" | tr '[:upper:]' '[:lower:]')" in
        1|true|yes|on) return 0 ;;
        *) return 1 ;;
    esac
}
is_false() {
    case "$(printf '%s' "${1:-}" | tr '[:upper:]' '[:lower:]')" in
        0|false|no|off) return 0 ;;
        *) return 1 ;;
    esac
}

# ─── Reports (stale ones never survive) ─────────────────────────────────────

REPORT_DIR="$SCAN_DIR/.hook-reports"
GITLEAKS_JSON="$REPORT_DIR/gitleaks-report.json"
MOBSFSCAN_JSON="$REPORT_DIR/mobsfscan-report.json"
SIGNING_JSON="$REPORT_DIR/signing-files.json"
SUMMARY_JSON="$REPORT_DIR/scan-summary.json"
mkdir -p "$REPORT_DIR"
rm -f "$GITLEAKS_JSON" "$MOBSFSCAN_JSON" "$SIGNING_JSON" "$SUMMARY_JSON" \
    "$REPORT_DIR/mobsfscan-stderr.log"

WORK_DIR=""
SCAN_COMPLETED=false
on_exit() {
    local rc=$?
    if [ "$SCAN_COMPLETED" != true ]; then
        # An aborted run must never leave (or look like) a passing summary
        printf '{"status":"error","severity":"high","reason":"scan aborted before completion","exitCode":%d}\n' \
            "$rc" > "$SUMMARY_JSON" 2>/dev/null || true
        chmod 600 "$SUMMARY_JSON" 2>/dev/null || true
    fi
    if [ -n "$WORK_DIR" ] && [ -d "$WORK_DIR" ]; then
        chmod -R u+w "$WORK_DIR" 2>/dev/null || true
        rm -rf "$WORK_DIR"
    fi
    exit "$rc"
}
trap on_exit EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/mobhook-ci-security.XXXXXX")" \
    || fatal "Could not create a private temp directory."
WORK_DIR="$(cd "$WORK_DIR" && pwd -P)"

# JSON-escape one value for a log line: a file name with a newline or escape
# sequence cannot forge CI log lines.
json_str() {
    jq -rn --arg v "$1" '$v | @json'
}

# ─── Pinned tool install (private cache, verified) ──────────────────────────
# Tools are run by absolute path from TOOLS_BIN, a private cache directory that
# also goes first on PATH: semgrep's wrapper finds its `pysemgrep` helper, and
# mobsfscan finds `semgrep`, through PATH, and must get the pinned copies, not
# a brew or global pipx install. Prerequisites are never installed here: a
# missing one stops the scan.

SECURITY_TOOLS_DIR="${SECURITY_TOOLS_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/mobhook-security}"
TOOLS_BIN="$SECURITY_TOOLS_DIR/bin"
mkdir -p "$TOOLS_BIN"
TOOLS_BIN="$(cd "$TOOLS_BIN" && pwd -P)"
export PATH="$TOOLS_BIN:$PATH"
GITLEAKS="$TOOLS_BIN/gitleaks"
SEMGREP="$TOOLS_BIN/semgrep"
MOBSFSCAN="$TOOLS_BIN/mobsfscan"

require_prerequisite() {
    command -v "$1" >/dev/null 2>&1 \
        || fatal "$1 is required ($2) but not installed. Preinstall it on this machine."
}

# Prints the version a cached tool reports (digits and dots), or nothing.
installed_version() {
    local output=""
    [ -x "$1" ] || return 0
    case "$(basename "$1")" in
        gitleaks) output="$("$1" version 2>/dev/null || true)" ;;
        semgrep) output="$("$1" --version 2>/dev/null || true)" ;;
        mobsfscan) output="$("$1" --version 2>&1 || true)" ;;
    esac
    printf '%s\n' "$output" | grep -oE '[0-9]+(\.[0-9]+)+' | head -1 || true
}

sha256_of() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | awk '{print $1}'
    else
        shasum -a 256 "$1" | awk '{print $1}'
    fi
}

install_gitleaks() {
    local os arch expected archive url actual dl
    case "$(uname -s)" in
        Darwin) os="darwin" ;;
        Linux) os="linux" ;;
        *) fatal "No pinned gitleaks release for OS $(uname -s)." ;;
    esac
    case "$(uname -m)" in
        arm64|aarch64) arch="arm64" ;;
        x86_64|amd64) arch="x64" ;;
        *) fatal "No pinned gitleaks release for architecture $(uname -m)." ;;
    esac
    case "${os}_${arch}" in
        darwin_arm64) expected="$GITLEAKS_SHA256_DARWIN_ARM64" ;;
        darwin_x64) expected="$GITLEAKS_SHA256_DARWIN_X64" ;;
        linux_arm64) expected="$GITLEAKS_SHA256_LINUX_ARM64" ;;
        linux_x64) expected="$GITLEAKS_SHA256_LINUX_X64" ;;
    esac

    require_prerequisite curl "to download gitleaks"
    require_prerequisite tar "to unpack gitleaks"
    command -v sha256sum >/dev/null 2>&1 \
        || require_prerequisite shasum "or sha256sum, to verify gitleaks"

    archive="gitleaks_${GITLEAKS_VERSION}_${os}_${arch}.tar.gz"
    url="https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/${archive}"
    dl="$WORK_DIR/gitleaks-download"
    mkdir -p "$dl"
    echo "[Install] gitleaks $GITLEAKS_VERSION from $url"
    curl -fsSL --proto '=https' --tlsv1.2 --retry 3 -o "$dl/$archive" "$url" \
        || fatal "gitleaks download failed: $url"

    actual="$(sha256_of "$dl/$archive")"
    if [ "$actual" != "$expected" ]; then
        fatal "gitleaks checksum mismatch for $archive (expected $expected, got $actual). Not installed."
    fi
    tar -xzf "$dl/$archive" -C "$dl" gitleaks \
        || fatal "Could not unpack gitleaks from $archive."
    chmod 0755 "$dl/gitleaks"
    mv -f "$dl/gitleaks" "$GITLEAKS"
    echo "  ✅ gitleaks $GITLEAKS_VERSION installed (SHA-256 verified)"
}

# Prints "X.Y" for a Python interpreter, or nothing.
python_minor() {
    "$1" -c 'import sys; print("%d.%d" % sys.version_info[:2])' 2>/dev/null || true
}

is_supported_python() {
    local v
    v="$(python_minor "$1")"
    [ -n "$v" ] || return 1
    case " $SUPPORTED_PYTHON_MINORS " in
        *" $v "*) return 0 ;;
    esac
    return 1
}

PYTHON_BIN=""
find_compatible_python() {
    local ver pyenv_ver candidate bin
    [ -n "$PYTHON_BIN" ] && return 0

    if [ -n "${SECURITY_PYTHON:-}" ]; then
        is_supported_python "$SECURITY_PYTHON" \
            || fatal "SECURITY_PYTHON=$SECURITY_PYTHON is not Python ${SUPPORTED_PYTHON_MINORS// /, }."
        PYTHON_BIN="$SECURITY_PYTHON"
        return 0
    fi

    if command -v pyenv >/dev/null 2>&1; then
        for ver in $SUPPORTED_PYTHON_MINORS; do
            # `|| true`: no matching version must not abort under set -e
            pyenv_ver="$(pyenv versions --bare 2>/dev/null | grep "^${ver}\.[0-9]*$" | sort -t. -k3,3n | tail -1 || true)"
            [ -n "$pyenv_ver" ] || continue
            candidate="$(pyenv root)/versions/${pyenv_ver}/bin/python3"
            if [ -x "$candidate" ] && is_supported_python "$candidate"; then
                PYTHON_BIN="$candidate"
                echo "  Python via pyenv: $PYTHON_BIN"
                return 0
            fi
        done
    fi

    for bin in $(printf 'python%s ' $SUPPORTED_PYTHON_MINORS) python3; do
        candidate="$(command -v "$bin" 2>/dev/null || true)"
        if [ -n "$candidate" ] && is_supported_python "$candidate"; then
            PYTHON_BIN="$candidate"
            echo "  Python on PATH: $PYTHON_BIN ($(python_minor "$candidate"))"
            return 0
        fi
    done

    fatal "Python ${SUPPORTED_PYTHON_MINORS// /, } is required to install semgrep and mobsfscan, but none was found (SECURITY_PYTHON, pyenv, PATH). Preinstall one on this machine."
}

# pipx-installs <package>==<version> into the private cache (own PIPX_HOME),
# with the explicit compatible Python. Errors are shown, never hidden.
pipx_install_pinned() {
    local package="$1" version="$2"
    require_prerequisite pipx "to install $package $version"
    find_compatible_python
    echo "[Install] $package $version via pipx (Python $(python_minor "$PYTHON_BIN"))..."
    PIPX_HOME="$SECURITY_TOOLS_DIR/pipx" \
        PIPX_BIN_DIR="$TOOLS_BIN" \
        PIPX_MAN_DIR="$SECURITY_TOOLS_DIR/man" \
        pipx install --force --python "$PYTHON_BIN" "${package}==${version}" \
        || fatal "$package $version installation via pipx failed."
}

verify_pinned() {
    local found
    found="$(installed_version "$1")"
    [ "$found" = "$2" ] \
        || fatal "$(basename "$1") in $TOOLS_BIN is ${found:-missing or broken}, but $2 is pinned."
    echo "  ✅ $(basename "$1") $2"
}

[ "$(installed_version "$GITLEAKS")" = "$GITLEAKS_VERSION" ] || install_gitleaks
[ "$(installed_version "$SEMGREP")" = "$SEMGREP_VERSION" ] || pipx_install_pinned semgrep "$SEMGREP_VERSION"
[ "$(installed_version "$MOBSFSCAN")" = "$MOBSFSCAN_VERSION" ] || pipx_install_pinned mobsfscan "$MOBSFSCAN_VERSION"

echo "[Tools] Pinned scanners ($TOOLS_BIN):"
verify_pinned "$GITLEAKS" "$GITLEAKS_VERSION"
verify_pinned "$SEMGREP" "$SEMGREP_VERSION"
verify_pinned "$MOBSFSCAN" "$MOBSFSCAN_VERSION"

# ─── Config ─────────────────────────────────────────────────────────────────

CONFIG_EXPLICIT=false
if [ -n "${CONFIG_DIR:-}" ]; then
    CONFIG_EXPLICIT=true
    CONFIG_DIR="$(cd "$CONFIG_DIR" 2>/dev/null && pwd -P)" \
        || fatal "CONFIG_DIR does not exist."
else
    CONFIG_DIR="$SCRIPT_DIR"
fi

# "path/in/repo" for a file inside the scanned repo, else "central <path>"
config_label() {
    case "$1" in
        "$SCAN_DIR"/*) echo "${1#"$SCAN_DIR"/} (in the scanned repo)" ;;
        *) echo "central $1" ;;
    esac
}

GITLEAKS_CONFIG="$CONFIG_DIR/gitleaks.toml"
MOBSF_CONFIG="$CONFIG_DIR/.mobsf"
if [ "$CONFIG_EXPLICIT" = true ]; then
    [ -f "$GITLEAKS_CONFIG" ] || fatal "CONFIG_DIR has no gitleaks.toml."
    [ -f "$MOBSF_CONFIG" ] || fatal "CONFIG_DIR has no .mobsf."
fi

echo "=========================================="
echo " CI Security Scan"
echo "=========================================="
echo " Project : $(json_str "$PROJECT_NAME")"
echo " Branch  : $(json_str "$BRANCH_NAME")"
echo " Commit  : $(json_str "$COMMIT_SHA")"
echo " Base    : $(json_str "origin/$BASE_BRANCH")"
if [ -f "$GITLEAKS_CONFIG" ]; then
    echo " gitleaks config : $(json_str "$(config_label "$GITLEAKS_CONFIG")")"
else
    echo " gitleaks config : built-in defaults ([WARN] no gitleaks.toml next to this script)"
    GITLEAKS_CONFIG=""
fi
if [ -f "$MOBSF_CONFIG" ]; then
    echo " mobsfscan config: $(json_str "$(config_label "$MOBSF_CONFIG")")"
else
    echo " mobsfscan config: built-in defaults ([WARN] no .mobsf next to this script)"
    MOBSF_CONFIG=""
fi
echo "=========================================="
echo ""

SCAN_ERRORS=0
ERROR_NOTES=""
scan_error() {
    SCAN_ERRORS=$((SCAN_ERRORS + 1))
    ERROR_NOTES="${ERROR_NOTES}${ERROR_NOTES:+$'\n'}$1"
    echo "  ❌ $1"
}

# ─── Commit range BASE..HEAD ────────────────────────────────────────────────

RANGE=""
HEAD_SHA="$(git -C "$SCAN_DIR" rev-parse HEAD)"
if ! git check-ref-format --branch "$BASE_BRANCH" >/dev/null 2>&1; then
    fatal "BASE_BRANCH is not a valid branch name: $(json_str "$BASE_BRANCH")"
fi
BASE_REF="refs/remotes/origin/$BASE_BRANCH"
if ! git -C "$SCAN_DIR" rev-parse -q --verify "${BASE_REF}^{commit}" >/dev/null 2>&1; then
    echo "[Range] fetching origin/$BASE_BRANCH..."
    git -C "$SCAN_DIR" fetch --no-tags -q origin "+refs/heads/${BASE_BRANCH}:${BASE_REF}" 2>&1 \
        || echo "  could not fetch origin/$BASE_BRANCH"
fi
if BASE_SHA="$(git -C "$SCAN_DIR" rev-parse -q --verify "${BASE_REF}^{commit}" 2>/dev/null)"; then
    RANGE="${BASE_SHA}..${HEAD_SHA}"
    echo "[Range] origin/$BASE_BRANCH..HEAD ($(git -C "$SCAN_DIR" rev-list --count "$RANGE") commit(s))"
elif is_true "${SCAN_RANGE_OPTIONAL:-}"; then
    echo "[Range] origin/$BASE_BRANCH not found; SCAN_RANGE_OPTIONAL=1: scanning the tracked tree only"
else
    scan_error "origin/$BASE_BRANCH could not be resolved, so the commit range was not scanned (set BASE_BRANCH, or SCAN_RANGE_OPTIONAL=1 to scan the tree only)"
fi

# Merge commits: --diff-merges=remerge shows what a merge changed beyond the
# automatic merge (conflict resolutions, "evil" merges); plain `git log -p`
# shows no diff for merges at all. Needs git >= 2.36.
MERGE_OPTS=""
if [ -n "$RANGE" ]; then
    if git -C "$SCAN_DIR" log -1 --format= --diff-merges=remerge HEAD >/dev/null 2>&1; then
        MERGE_OPTS=" --diff-merges=remerge"
    else
        echo "[Range] [WARN] git < 2.36: changes made inside merge commits are covered by the tree scan only"
    fi
fi

# ─── Tracked tree of HEAD (exported to a private dir) ───────────────────────
# A temporary index + checkout-index exports exactly HEAD's tracked files,
# without untracked/ignored files and without honouring export-ignore.

TREE_DIR="$WORK_DIR/tree"
TREE_OK=true
if ! ( export GIT_INDEX_FILE="$WORK_DIR/index" GIT_LFS_SKIP_SMUDGE=1
       git -C "$SCAN_DIR" read-tree HEAD &&
       git -C "$SCAN_DIR" checkout-index -a -f --prefix="$TREE_DIR/" ); then
    TREE_OK=false
    scan_error "could not export the tracked tree of HEAD"
fi
mkdir -p "$TREE_DIR"

# ─── [1/3] gitleaks — secret detection ──────────────────────────────────────

echo ""
echo "[1/3] gitleaks — secret detection (history + tracked tree)..."
GL_START=$(date +%s)
GITLEAKS_ISSUES=0
GITLEAKS_FAILED=false

# run_gitleaks <label> <workdir> <report> <mode args...>; returns 0 when the
# report is a usable JSON array (findings or not), 1 on a scanner error.
run_gitleaks() {
    local label="$1" dir="$2" report="$3" rc=0
    shift 3
    local args=("$@" --redact --no-banner --report-format json --report-path "$report")
    [ -n "$GITLEAKS_CONFIG" ] && args+=(--config "$GITLEAKS_CONFIG")
    ( cd "$dir" && "$GITLEAKS" "${args[@]}" ) 2>&1 || rc=$?
    if [ -s "$report" ] && jq -e 'type == "array"' "$report" >/dev/null 2>&1; then
        if [ "$rc" -ne 0 ] && [ "$(jq 'length' "$report")" -eq 0 ]; then
            scan_error "gitleaks ($label) failed (exit code $rc) without findings: treated as a scanner error"
            return 1
        fi
        return 0
    fi
    scan_error "gitleaks ($label) failed (exit code $rc) without a usable report: treated as a scanner error"
    return 1
}

echo '[]' > "$WORK_DIR/gl-history.json"
echo '[]' > "$WORK_DIR/gl-tree.json"
if [ -n "$RANGE" ]; then
    rm -f "$WORK_DIR/gl-history.json"
    run_gitleaks "history" "$SCAN_DIR" "$WORK_DIR/gl-history.json" \
        git --log-opts="${RANGE}${MERGE_OPTS}" . || GITLEAKS_FAILED=true
fi
if [ "$TREE_OK" = true ]; then
    rm -f "$WORK_DIR/gl-tree.json"
    run_gitleaks "tracked tree" "$TREE_DIR" "$WORK_DIR/gl-tree.json" \
        dir . || GITLEAKS_FAILED=true
fi
[ -s "$WORK_DIR/gl-history.json" ] && jq -e 'type == "array"' "$WORK_DIR/gl-history.json" >/dev/null 2>&1 || echo '[]' > "$WORK_DIR/gl-history.json"
[ -s "$WORK_DIR/gl-tree.json" ] && jq -e 'type == "array"' "$WORK_DIR/gl-tree.json" >/dev/null 2>&1 || echo '[]' > "$WORK_DIR/gl-tree.json"

# Defence in depth: keep only what locates a finding. Secret/Match/Line could
# still carry part of a secret (a rule whose capture group is not the whole
# secret), and Author/Email are personal data.
jq -s '[(.[0][] | . + {ScanScope: "history"}), (.[1][] | . + {ScanScope: "tree"})]
       | map(del(.Match, .Line, .Author, .Email) | .Secret = "REDACTED")' \
    "$WORK_DIR/gl-history.json" "$WORK_DIR/gl-tree.json" > "$GITLEAKS_JSON"
GITLEAKS_ISSUES="$(jq 'length' "$GITLEAKS_JSON")"

GITLEAKS_SUMMARY="No findings."
if [ "$GITLEAKS_ISSUES" -gt 0 ]; then
    echo "  ❌ $GITLEAKS_ISSUES secret finding(s)"
    echo "  ┌─ Findings (values redacted) ───────────────────────────────────────"
    jq -r 'to_entries[] | .key as $i | .value |
        "  │ [\($i + 1)] \(.RuleID | @json) (\(.ScanScope))",
        "  │     File  : \(.File | @json):\(.StartLine)" +
            (if (.Commit // "") != "" then "  commit \(.Commit[0:12])" else "" end),
        "  │"' "$GITLEAKS_JSON"
    echo "  └────────────────────────────────────────────────────────────────────"
    GITLEAKS_SUMMARY="$(jq -r '[.[] | "• \(.RuleID) — \(.File | @json):\(.StartLine)"] | .[0:5] | join("\n")' "$GITLEAKS_JSON")"
    if [ "$GITLEAKS_ISSUES" -gt 5 ]; then
        GITLEAKS_SUMMARY="${GITLEAKS_SUMMARY}"$'\n'"... and $((GITLEAKS_ISSUES - 5)) more"
    fi
elif [ "$GITLEAKS_FAILED" = true ]; then
    GITLEAKS_SUMMARY="gitleaks failed without a usable report."
else
    echo "  ✅ No secrets found"
fi
GITLEAKS_SEVERITY_SUMMARY="$(jq -c 'group_by(.Severity // "UNKNOWN") | map({key: (.[0].Severity // "UNKNOWN"), value: length}) | from_entries' "$GITLEAKS_JSON")"
GL_DURATION=$(( $(date +%s) - GL_START ))

# ─── [2/3] Signing material ─────────────────────────────────────────────────
# gitleaks cannot judge binary keystores/certificates, so they are blocked by
# file name: added anywhere in BASE..HEAD (--diff-filter=A per commit, so an
# added-then-deleted file still counts; --cc also lists files added by a merge
# commit itself) or tracked in HEAD.

echo ""
echo "[2/3] Signing material (.jks .keystore .p12 .pfx .p8 .mobileprovision)..."
: > "$WORK_DIR/signing.lst"

is_signing_file() {
    local rc=1
    shopt -s nocasematch
    case "$1" in
        *.jks|*.keystore|*.p12|*.pfx|*.p8|*.mobileprovision) rc=0 ;;
    esac
    shopt -u nocasematch
    return "$rc"
}

collect_signing_files() {  # reads NUL-separated paths on stdin
    local name
    while IFS= read -r -d '' name; do
        [ -n "$name" ] || continue
        if is_signing_file "$name"; then
            jq -n --arg n "$name" '$n' >> "$WORK_DIR/signing.lst"
        fi
    done
}

if [ -n "$RANGE" ]; then
    git -C "$SCAN_DIR" log -z --format= --name-only --diff-filter=A --no-renames --cc "$RANGE" \
        > "$WORK_DIR/added.z" || scan_error "git log failed while listing files added in the range"
    collect_signing_files < "$WORK_DIR/added.z"
fi
git -C "$SCAN_DIR" ls-tree -r -z --name-only HEAD > "$WORK_DIR/tracked.z" \
    || scan_error "git ls-tree failed while listing tracked files"
collect_signing_files < "$WORK_DIR/tracked.z"

jq -s 'unique' "$WORK_DIR/signing.lst" > "$SIGNING_JSON"
SIGNING_ISSUES="$(jq 'length' "$SIGNING_JSON")"
if [ "$SIGNING_ISSUES" -gt 0 ]; then
    echo "  ❌ $SIGNING_ISSUES signing-material file(s) in the range or the tracked tree:"
    jq -r '.[] | "     - \(@json)"' "$SIGNING_JSON"
    echo "     Remove them from the branch history and rotate the material if it was ever pushed."
else
    echo "  ✅ No signing material"
fi

# ─── [3/3] mobsfscan — mobile security patterns ─────────────────────────────

echo ""
echo "[3/3] mobsfscan — mobile security patterns (tracked tree)..."
MS_START=$(date +%s)
MOBSFSCAN_ISSUES=0
MOBSFSCAN_FAILED=false
MOBSFSCAN_SEVERITY_SUMMARY="{}"
MOBSFSCAN_SUMMARY="No findings."
MS_RAW="$WORK_DIR/mobsfscan-raw.json"
MS_ERR="$WORK_DIR/mobsfscan-stderr.txt"

# Bounded, sanitized tail of mobsfscan's stderr: last 20 lines, control
# characters removed, 300 characters per line, private paths replaced.
print_stderr_tail() {
    [ -s "$MS_ERR" ] || return 0
    echo "  [mobsfscan stderr, last lines]:"
    tail -n 20 "$MS_ERR" | LC_ALL=C tr -d '\000-\010\013-\037\177' | cut -c1-300 \
        | awk -v w="$WORK_DIR" -v h="${HOME:-/nonexistent}" '{
            while ((i = index($0, w)) > 0) $0 = substr($0, 1, i - 1) "<tree>" substr($0, i + length(w));
            while ((i = index($0, h)) > 0) $0 = substr($0, 1, i - 1) "~" substr($0, i + length(h));
            print "    " $0 }'
}

if [ "$TREE_OK" = true ]; then
    MS_EXIT=0
    MS_ARGS=(. --json)
    [ -n "$MOBSF_CONFIG" ] && MS_ARGS+=(--config "$MOBSF_CONFIG")
    ( cd "$TREE_DIR" && "$MOBSFSCAN" "${MS_ARGS[@]}" ) \
        > "$MS_RAW" 2> "$MS_ERR" || MS_EXIT=$?
    print_stderr_tail

    # Usable = an object with a "results" object. mobsfscan exits 1 when it has
    # ERROR findings, so a non-zero exit with usable findings is not a crash.
    # Errors that are plain strings (e.g. "semgrep not found") or have level
    # "error" mean (part of) the scan did not run: fail closed.
    if jq -e 'type == "object" and (.results | type == "object")' "$MS_RAW" >/dev/null 2>&1; then
        jq --arg w "$TREE_DIR/" '
            def rel: if type == "string" then ltrimstr($w) | ltrimstr("./") else . end;
            walk(if type == "object" then del(.match_string)
                   | (if has("file_path") then .file_path |= rel else . end)
                 else . end)' "$MS_RAW" > "$MOBSFSCAN_JSON"
        MOBSFSCAN_ISSUES="$(jq '[.results[] | (.files // []) | length] | add // 0' "$MOBSFSCAN_JSON")"
        MS_FATAL_ERRORS="$(jq '[(.errors // [])[] | select(type == "string" or (type == "object" and ((.level // "") | ascii_downcase) == "error"))] | length' "$MOBSFSCAN_JSON")"
        if [ "$MS_FATAL_ERRORS" -gt 0 ]; then
            MOBSFSCAN_FAILED=true
            scan_error "mobsfscan reported $MS_FATAL_ERRORS scanner error(s) (e.g. semgrep missing or failing): treated as a scanner error"
        elif [ "$MS_EXIT" -ne 0 ] && [ "$MOBSFSCAN_ISSUES" -eq 0 ]; then
            MOBSFSCAN_FAILED=true
            scan_error "mobsfscan failed (exit code $MS_EXIT) without findings: treated as a scanner error"
        fi
    else
        MOBSFSCAN_FAILED=true
        echo '{"results": {}, "errors": ["mobsfscan produced no usable report"]}' > "$MOBSFSCAN_JSON"
        scan_error "mobsfscan failed (exit code $MS_EXIT) without a usable report: treated as a scanner error"
    fi
else
    MOBSFSCAN_FAILED=true
    echo '{"results": {}, "errors": ["tracked tree not exported"]}' > "$MOBSFSCAN_JSON"
fi

if [ "$MOBSFSCAN_ISSUES" -gt 0 ]; then
    MOBSFSCAN_SEVERITY_SUMMARY="$(jq -c '[.results | to_entries[] | select(.value.files != null)]
        | group_by(.value.metadata.severity // "UNKNOWN")
        | map({key: (.[0].value.metadata.severity // "UNKNOWN"), value: (map(.value.files | length) | add)})
        | from_entries' "$MOBSFSCAN_JSON")"
    echo "  ⚠️  $MOBSFSCAN_ISSUES finding(s)$(is_true "${FAIL_ON_FINDINGS:-}" && echo " (FAIL_ON_FINDINGS=1: blocking)" || echo " (informational)")"
    echo "  ┌─ Findings ─────────────────────────────────────────────────────────"
    jq -r '[.results | to_entries[] | select(.value.files != null) |
            .key as $rule | .value.metadata as $m | .value.files[]? |
            {rule: $rule, sev: ($m.severity // "UNKNOWN"), file: .file_path,
             line: (.match_lines[0] // 0), cwe: ($m.cwe // "")}]
        | to_entries[] | .key as $i | .value |
        "  │ [\($i + 1)] [\(.sev | @json)] \(.rule | @json)",
        "  │     File  : \(.file | @json):\(.line)",
        (if .cwe != "" then "  │     CWE   : \(.cwe | @json)" else empty end),
        "  │"' "$MOBSFSCAN_JSON"
    echo "  └────────────────────────────────────────────────────────────────────"
    MOBSFSCAN_SUMMARY="$(jq -r '[.results | to_entries[] | select(.value.files != null) |
        .key as $rule | .value.metadata.severity as $sev | .value.files[]? |
        "• [\($sev // "UNKNOWN")] \($rule) — \(.file_path | @json):\(.match_lines[0] // 0)"]
        | .[0:5] | join("\n")' "$MOBSFSCAN_JSON")"
    if [ "$MOBSFSCAN_ISSUES" -gt 5 ]; then
        MOBSFSCAN_SUMMARY="${MOBSFSCAN_SUMMARY}"$'\n'"... and $((MOBSFSCAN_ISSUES - 5)) more"
    fi
elif [ "$MOBSFSCAN_FAILED" = true ]; then
    MOBSFSCAN_SUMMARY="mobsfscan failed without a usable report."
else
    echo "  ✅ No issues found"
fi
MS_DURATION=$(( $(date +%s) - MS_START ))
echo ""

# ─── Result ─────────────────────────────────────────────────────────────────

BLOCKING=true
is_false "${SECRET_SCAN_BLOCKING:-true}" && BLOCKING=false
FAIL_ON_MS=false
is_true "${FAIL_ON_FINDINGS:-}" && FAIL_ON_MS=true

TOTAL_FAILURES=0
{ [ "$GITLEAKS_ISSUES" -gt 0 ] || [ "$GITLEAKS_FAILED" = true ]; } && TOTAL_FAILURES=$((TOTAL_FAILURES + 1))
[ "$SIGNING_ISSUES" -gt 0 ] && TOTAL_FAILURES=$((TOTAL_FAILURES + 1))
{ [ "$MOBSFSCAN_ISSUES" -gt 0 ] || [ "$MOBSFSCAN_FAILED" = true ]; } && TOTAL_FAILURES=$((TOTAL_FAILURES + 1))
# Errors outside a scanner (range, tree export) still fail the scan
[ "$SCAN_ERRORS" -gt 0 ] && [ "$TOTAL_FAILURES" -eq 0 ] && TOTAL_FAILURES=1
TOTAL_ISSUES=$((GITLEAKS_ISSUES + SIGNING_ISSUES + MOBSFSCAN_ISSUES))

# Overall severity = the highest level over all checks; any jq failure, scanner
# error, gitleaks or signing finding, or unknown mobsfscan severity is "high".
OVERALL_SEVERITY="$(jq -n -r \
    --argjson ms "$MOBSFSCAN_SEVERITY_SUMMARY" \
    --argjson glIssues "$GITLEAKS_ISSUES" \
    --argjson signIssues "$SIGNING_ISSUES" \
    --argjson msIssues "$MOBSFSCAN_ISSUES" \
    --argjson errors "$SCAN_ERRORS" '
    def rank: ascii_downcase
        | if . == "critical" then 4
          elif . == "high" or . == "error" then 3
          elif . == "medium" or . == "warning" then 2
          elif . == "low" or . == "info" then 1
          else 3 end;
    ( [ (if $glIssues > 0 or $signIssues > 0 or $errors > 0 then 3 else 0 end),
        (if $msIssues > 0 and ($ms | length) == 0 then 3 else 0 end),
        ($ms | keys[] | rank) ] | max ) as $r
    | ["none", "low", "medium", "high", "critical"][$r]' 2>/dev/null)" || OVERALL_SEVERITY="high"
case "$OVERALL_SEVERITY" in
    none|low|medium|high|critical) ;;
    *) OVERALL_SEVERITY="high" ;;
esac

SCAN_STATUS="pass"
[ "$TOTAL_FAILURES" -gt 0 ] && SCAN_STATUS="fail"
[ "$SCAN_ERRORS" -gt 0 ] && SCAN_STATUS="error"
TOTAL_DURATION=$((GL_DURATION + MS_DURATION))

EXIT_CODE=0
EXIT_REASON=""
if [ "$SCAN_ERRORS" -gt 0 ]; then
    EXIT_CODE=1; EXIT_REASON="$SCAN_ERRORS scanner error(s): the scan is incomplete (always blocking)"
elif [ "$BLOCKING" = true ] && [ $((GITLEAKS_ISSUES + SIGNING_ISSUES)) -gt 0 ]; then
    EXIT_CODE=1; EXIT_REASON="secrets/signing material found: remove AND rotate them (SECRET_SCAN_BLOCKING=false reports without failing)"
elif [ "$FAIL_ON_MS" = true ] && [ "$MOBSFSCAN_ISSUES" -gt 0 ]; then
    EXIT_CODE=1; EXIT_REASON="mobsfscan findings with FAIL_ON_FINDINGS=1"
fi

echo "=========================================="
echo " Result: $( [ "$EXIT_CODE" -eq 0 ] && echo '✅ PASS' || echo '❌ FAIL' ) (status: $SCAN_STATUS)"
echo " Issues: $TOTAL_ISSUES ($GITLEAKS_ISSUES gitleaks, $SIGNING_ISSUES signing material, $MOBSFSCAN_ISSUES mobsfscan)"
[ -n "$EXIT_REASON" ] && echo " Reason: $EXIT_REASON"
[ "$BLOCKING" = false ] && [ $((GITLEAKS_ISSUES + SIGNING_ISSUES)) -gt 0 ] && \
    echo " [WARN] SECRET_SCAN_BLOCKING=false: secret findings do not fail this build"
echo " Duration: ${TOTAL_DURATION}s"
echo "=========================================="

# ─── Machine-readable summary ───────────────────────────────────────────────

jq -n \
    --arg project "$PROJECT_NAME" \
    --arg branch "$BRANCH_NAME" \
    --arg commit "$COMMIT_SHA" \
    --arg status "$SCAN_STATUS" \
    --arg severity "$OVERALL_SEVERITY" \
    --arg range "${RANGE:+origin/$BASE_BRANCH..HEAD}" \
    --arg errors "$ERROR_NOTES" \
    --argjson blocking "$BLOCKING" \
    --argjson totalIssues "$TOTAL_ISSUES" \
    --argjson totalFailures "$TOTAL_FAILURES" \
    --argjson scanErrors "$SCAN_ERRORS" \
    --argjson gitleaksIssues "$GITLEAKS_ISSUES" \
    --argjson signingIssues "$SIGNING_ISSUES" \
    --argjson mobsfscanIssues "$MOBSFSCAN_ISSUES" \
    --argjson gitleaksDuration "$GL_DURATION" \
    --argjson mobsfscanDuration "$MS_DURATION" \
    --argjson totalDuration "$TOTAL_DURATION" \
    --arg gitleaksSummary "$GITLEAKS_SUMMARY" \
    --arg mobsfscanSummary "$MOBSFSCAN_SUMMARY" \
    --argjson gitleaksSeverity "$GITLEAKS_SEVERITY_SUMMARY" \
    --argjson mobsfscanSeverity "$MOBSFSCAN_SEVERITY_SUMMARY" \
    --slurpfile signingFiles "$SIGNING_JSON" \
    --arg timestamp "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
    '{
        project: $project,
        branch: $branch,
        commit: $commit,
        status: $status,
        severity: $severity,
        blocking: $blocking,
        range: (if $range == "" then null else $range end),
        totalIssues: $totalIssues,
        totalFailures: $totalFailures,
        scanErrors: {count: $scanErrors, details: (if $errors == "" then [] else ($errors | split("\n")) end)},
        gitleaks: {
            issues: $gitleaksIssues,
            duration: $gitleaksDuration,
            summary: $gitleaksSummary,
            severityBreakdown: $gitleaksSeverity
        },
        signingFiles: {
            issues: $signingIssues,
            files: $signingFiles[0]
        },
        mobsfscan: {
            issues: $mobsfscanIssues,
            duration: $mobsfscanDuration,
            summary: $mobsfscanSummary,
            severityBreakdown: $mobsfscanSeverity
        },
        totalDuration: $totalDuration,
        timestamp: $timestamp
    }' > "$SUMMARY_JSON"
SCAN_COMPLETED=true

chmod 600 "$GITLEAKS_JSON" "$MOBSFSCAN_JSON" "$SIGNING_JSON" "$SUMMARY_JSON" 2>/dev/null || true

echo ""
echo "📄 Reports:"
echo "   ├── .hook-reports/gitleaks-report.json"
echo "   ├── .hook-reports/signing-files.json"
echo "   ├── .hook-reports/mobsfscan-report.json"
echo "   └── .hook-reports/scan-summary.json"
echo ""

exit "$EXIT_CODE"
