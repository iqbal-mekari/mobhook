#!/bin/bash
# =============================================================================
# Mobile Security Scan (local pre-push hook step)
# =============================================================================
# Scans what is being PUSHED, not the working tree:
#   1. gitleaks over the pushed commit range(s) (`gitleaks git`), so a secret
#      added in one commit and deleted in a later one is still caught, and
#      untracked / gitignored files (a local .env) never block a push
#   2. signing material added in the pushed range(s): by name (.jks .keystore
#      .bks .jceks .p12 .pfx .p8 .mobileprovision, also with a .b64/.base64/
#      .txt suffix) and by content (Java KeyStore / JCEKS magic bytes)
#   3. mobsfscan (mobile security patterns) over the tree of each pushed tip
#      commit, exported as stored in git (no .gitattributes processing)
#
# A pushed tag that points directly at a tree or blob is scanned as content.
# Octopus merges (3+ parents) are also scanned against their first parent.
# A range that reaches the boundary of a shallow clone fails the step.
#
# Ranges come from the pre-push stdin lines
#   "<local ref> <local sha> <remote ref> <remote sha>"
# and "$1" (the remote name):
#   - update of an existing branch : <remote sha>..<local sha>
#   - new branch (remote sha zero) : <local sha> --not --remotes=<remote>
#   - delete (local sha zero)      : nothing to scan
# Run by hand (stdin empty or a terminal): origin/<default branch>..HEAD, where
# the default branch is $BASE_BRANCH, else origin/HEAD, else origin/main or
# origin/master; if none resolves the scan FAILS.
#
# Privacy: everything runs locally; nothing leaves the machine.
#
# Fail closed: a missing scanner, a scanner crash or an unusable report fails
# the step. Nothing is ever installed from here; the exact install command is
# printed instead. MOBHOOK_ALLOW_MISSING_SCANNERS=1 explicitly downgrades a
# missing gitleaks/mobsfscan/semgrep to "skipped" (not recommended).
#
# Secrets handling: gitleaks runs with --redact, and Secret/Match/Line plus
# author name/email and the commit message are dropped from the saved report; mobsfscan's matched
# source text is dropped too. Reports are mode 600 in .hook-reports/.
#
# Config: gitleaks.toml and .mobsf next to this script (project-owned, kept by
# `mobhook update`), plus the repo-root .gitleaksignore (repo-relative
# fingerprints; gitleaks runs from the repo root).
# =============================================================================

set -uo pipefail
umask 077

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
NC='\033[0m'

# Versions pinned by the CI scan (ci-security-scan.sh); shown in install hints.
GITLEAKS_VERSION="8.30.1"
SEMGREP_VERSION="1.172.0"
MOBSFSCAN_VERSION="1.2.0"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
if ! PROJECT_ROOT="$(git rev-parse --show-toplevel)" || ! PROJECT_ROOT="$(cd "$PROJECT_ROOT" && pwd -P)"; then
    echo -e "${RED}❌ Not inside a git repository — cannot determine project root${NC}" >&2
    exit 1
fi
cd "$PROJECT_ROOT" || exit 1

REMOTE_NAME="${1:-}"

# =============================================================================
# TEMP FILES (private directory, always cleaned up)
# =============================================================================

WORK_DIR=""
# shellcheck disable=SC2317,SC2329  # invoked by the EXIT trap
cleanup() {
    if [ -n "$WORK_DIR" ] && [ -d "$WORK_DIR" ]; then
        rm -rf "$WORK_DIR"
    fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/mobhook-security.XXXXXX")" || {
    echo -e "${RED}❌ Could not create a private temp directory${NC}" >&2
    exit 1
}
WORK_DIR="$(cd "$WORK_DIR" && pwd -P)"

# =============================================================================
# REPORT SETUP (stale reports from an earlier run never survive)
# =============================================================================

REPORT_DIR="$PROJECT_ROOT/.hook-reports"
REPORT_FILE="$REPORT_DIR/security-scan-report.md"
GITLEAKS_JSON="$REPORT_DIR/gitleaks-report.json"
MOBSFSCAN_JSON="$REPORT_DIR/mobsfscan-report.json"
SIGNING_JSON="$REPORT_DIR/signing-files.json"
TIMESTAMP=$(date '+%Y-%m-%d %H:%M:%S')
TOTAL_FAILURES=0

mkdir -p "$REPORT_DIR" || {
    echo -e "${RED}❌ Could not create reports directory .hook-reports/${NC}" >&2
    exit 1
}
rm -f "$REPORT_FILE" "$GITLEAKS_JSON" "$MOBSFSCAN_JSON" "$SIGNING_JSON"

# =============================================================================
# HELPERS
# =============================================================================

# jq prelude: sanitize a value for use inside a markdown table cell.
JQ_MD='def md: (. // "") | tostring | gsub("[|`\\r\\n]"; " ");'

secure_reports() {
    chmod 600 "$REPORT_FILE" "$GITLEAKS_JSON" "$MOBSFSCAN_JSON" "$SIGNING_JSON" 2>/dev/null || true
}

# A repo-relative label for a config path (never an absolute home path)
rel_path() {
    case "$1" in
        "$PROJECT_ROOT"/*) echo "${1#"$PROJECT_ROOT"/}" ;;
        *) echo "$(basename "$1") (outside the repo)" ;;
    esac
}

# JSON-escape one value for console output (file names may hold newlines)
json_str() {
    jq -rn --arg v "$1" '$v | @json'
}

is_zero_sha() {
    case "$1" in
        *[!0]*) return 1 ;;
        *) return 0 ;;
    esac
}

is_sha() {
    case "$1" in
        ''|*[!0-9a-f]*) return 1 ;;
    esac
    [ "${#1}" -eq 40 ] || [ "${#1}" -eq 64 ]
}

# =============================================================================
# TOOL CHECK (never installs; missing = failure unless explicitly allowed)
# =============================================================================

echo -e "${BLUE}🔍 Checking required tools...${NC}"
ALLOW_MISSING=false
case "${MOBHOOK_ALLOW_MISSING_SCANNERS:-0}" in
    1|true|TRUE|yes|YES) ALLOW_MISSING=true ;;
esac

if ! command -v jq >/dev/null 2>&1; then
    echo -e "${RED}  ❌ jq not found — required to read the scan reports${NC}"
    echo -e "${CYAN}     Install: brew install jq${NC}"
    exit 1
fi

# GUI git clients (Xcode, Android Studio, Fork, ...) run hooks with a minimal
# PATH such as /usr/bin:/bin. Look for the scanners in the standard install
# locations too (Homebrew, pipx). The directories are APPENDED, so nothing
# already on PATH can be shadowed, and only absolute, existing directories
# are added. MOBHOOK_EXTRA_TOOL_DIRS (space-separated) replaces the default
# list; set it empty to add nothing.
if [ "${MOBHOOK_EXTRA_TOOL_DIRS+set}" = set ]; then
    read -r -a _tool_dirs <<<"$MOBHOOK_EXTRA_TOOL_DIRS"
else
    _tool_dirs=(/opt/homebrew/bin /usr/local/bin "${HOME:-/nonexistent}/.local/bin")
fi
for _dir in ${_tool_dirs[@]+"${_tool_dirs[@]}"}; do
    case "$_dir" in /*) ;; *) continue ;; esac
    case ":$PATH:" in
        *":$_dir:"*) ;;
        *) [ -d "$_dir" ] && PATH="$PATH:$_dir" ;;
    esac
done
unset _dir _tool_dirs
export PATH

GITLEAKS_AVAILABLE=true
MOBSFSCAN_AVAILABLE=true
MISSING_TOOLS=0

# require_scanner <tool> <install command>
require_scanner() {
    if command -v "$1" >/dev/null 2>&1; then
        echo -e "${GREEN}  ✅ $1 found${NC}"
        return 0
    fi
    MISSING_TOOLS=$((MISSING_TOOLS + 1))
    if [ "$ALLOW_MISSING" = true ]; then
        echo -e "${YELLOW}  ⚠️  $1 not found — skipped (MOBHOOK_ALLOW_MISSING_SCANNERS=1)${NC}"
    else
        echo -e "${RED}  ❌ $1 not found — the security scan cannot run without it${NC}"
    fi
    echo -e "${CYAN}     Install: $2${NC}"
    return 1
}

require_scanner gitleaks \
    "brew install gitleaks  (CI pins v$GITLEAKS_VERSION: https://github.com/gitleaks/gitleaks/releases/tag/v$GITLEAKS_VERSION)" \
    || GITLEAKS_AVAILABLE=false
# mobsfscan runs the `semgrep` on PATH; without it, part of its rules silently do not run
require_scanner mobsfscan "pipx install --python python3.13 mobsfscan==$MOBSFSCAN_VERSION" \
    || MOBSFSCAN_AVAILABLE=false
require_scanner semgrep "pipx install --python python3.13 semgrep==$SEMGREP_VERSION" \
    || MOBSFSCAN_AVAILABLE=false

if [ "$MISSING_TOOLS" -gt 0 ] && [ "$ALLOW_MISSING" != true ]; then
    echo ""
    echo -e "${RED}❌ $MISSING_TOOLS required scanner(s) missing: install them (commands above) and push again.${NC}"
    echo -e "${YELLOW}   To push without them anyway (not recommended): MOBHOOK_ALLOW_MISSING_SCANNERS=1 git push${NC}"
    exit 1
fi
echo ""

# =============================================================================
# PUSHED REFS -> what to scan
# =============================================================================

# LOG_OPTS[i]   `git log` revision spec of the new commits of one pushed ref
# TIPS[i]       commit at the tip of a pushed ref (mobsfscan scans its tree)
# OBJECTS[i]    "<type> <sha>" for a pushed tag that points at a tree or blob
LOG_OPTS=()
RANGE_LABELS=()
TIPS=()
OBJECTS=()
RANGE_ERROR=""

REMOTES_OPT="--remotes"
case "$REMOTE_NAME" in
    '') ;;
    *[!A-Za-z0-9._/-]*) ;;   # a URL or odd name: exclude every remote-tracking ref
    *) if grep -qxF -- "$REMOTE_NAME" <<< "$(git remote 2>/dev/null)"; then REMOTES_OPT="--remotes=$REMOTE_NAME"; fi ;;
esac

read_push_lines() {
    local local_ref local_sha remote_ref remote_sha type tip
    while read -r local_ref local_sha remote_ref remote_sha _rest; do
        [ -n "${local_ref:-}" ] || continue
        if ! is_sha "${local_sha:-}" || ! is_sha "${remote_sha:-}"; then
            RANGE_ERROR="unexpected pre-push input line (not '<ref> <sha> <ref> <sha>')"
            continue
        fi
        if is_zero_sha "$local_sha"; then
            continue   # branch/tag deletion: nothing new to scan
        fi
        # A tag may point at a commit, but also directly at a tree or a blob
        tip="$(git rev-parse -q --verify "${local_sha}^{}" 2>/dev/null || true)"
        type="$(git cat-file -t "$tip" 2>/dev/null || true)"
        case "$type" in
            commit) ;;
            tree|blob)
                OBJECTS+=("$type $tip")
                RANGE_LABELS+=("$remote_ref ($type)")
                continue ;;
            *)
                RANGE_ERROR="pushed object for $(json_str "$remote_ref") cannot be resolved locally"
                continue ;;
        esac
        if ! is_zero_sha "$remote_sha" && git cat-file -e "${remote_sha}^{commit}" 2>/dev/null; then
            LOG_OPTS+=("${remote_sha}..${tip}")
        else
            # New branch, or the remote tip is not known locally: everything
            # not already on a remote-tracking branch
            LOG_OPTS+=("${tip} --not ${REMOTES_OPT}")
        fi
        TIPS+=("$tip")
        RANGE_LABELS+=("$remote_ref")
    done
}

MANUAL_RUN=true
if [ ! -t 0 ]; then
    cat > "$WORK_DIR/push-stdin" || true
    if [ -s "$WORK_DIR/push-stdin" ]; then
        MANUAL_RUN=false
        read_push_lines < "$WORK_DIR/push-stdin"
    fi
fi

if [ "$MANUAL_RUN" = true ]; then
    BASE_REF=""
    if [ -n "${BASE_BRANCH:-}" ]; then
        candidates="refs/remotes/origin/$BASE_BRANCH"
    else
        candidates="$(git symbolic-ref -q refs/remotes/origin/HEAD 2>/dev/null || true) refs/remotes/origin/main refs/remotes/origin/master"
    fi
    for ref in $candidates; do
        if git rev-parse -q --verify "${ref}^{commit}" >/dev/null 2>&1; then
            BASE_REF="$ref"
            break
        fi
    done
    if [ -n "$BASE_REF" ]; then
        LOG_OPTS+=("$(git rev-parse "$BASE_REF")..$(git rev-parse HEAD)")
        TIPS+=("$(git rev-parse HEAD)")
        RANGE_LABELS+=("${BASE_REF#refs/remotes/}..HEAD")
    else
        RANGE_ERROR="manual run: could not resolve origin/<default branch> (set BASE_BRANCH or run 'git fetch origin')"
    fi
fi

# Every range must be a valid revision spec (gitleaks reports an invalid one
# as "no leaks"), and must not reach the boundary of a shallow clone (older
# commits would silently be missing).
SHALLOW_FILE="$(git rev-parse --absolute-git-dir)/shallow"
for opts in ${LOG_OPTS[@]+"${LOG_OPTS[@]}"}; do
    # shellcheck disable=SC2086  # opts is "<sha>..<sha>" or "<sha> --not --remotes[=name]"
    if ! git rev-list $opts > "$WORK_DIR/range-commits.txt" 2>/dev/null; then
        RANGE_ERROR="invalid commit range: $opts"
    elif [ -s "$SHALLOW_FILE" ] && grep -qFx -f "$SHALLOW_FILE" "$WORK_DIR/range-commits.txt"; then
        RANGE_ERROR="this clone is shallow and the pushed commits reach its boundary (run 'git fetch --unshallow')"
    fi
done

if [ -n "$RANGE_ERROR" ]; then
    echo -e "${RED}❌ $RANGE_ERROR — cannot tell what to scan${NC}"
    exit 1
fi
if [ "${#LOG_OPTS[@]}" -eq 0 ] && [ "${#OBJECTS[@]}" -eq 0 ]; then
    echo -e "${GREEN}✅ Nothing to scan (only deletions are being pushed)${NC}"
    exit 0
fi

# Merge commits: show what a merge changed beyond the automatic merge (needs
# git >= 2.36); plain `git log -p` shows no diff for merges at all. git skips
# remerge for octopus merges (3+ parents): those are scanned again against
# their first parent.
MERGE_OPTS=""
OCTOPUS_OPTS="-m"
if git log -1 --format= --diff-merges=remerge HEAD >/dev/null 2>&1; then
    MERGE_OPTS=" --diff-merges=remerge"
    OCTOPUS_OPTS="--diff-merges=first-parent"
else
    echo -e "${YELLOW}⚠️  git < 2.36: changes made inside merge commits are not scanned${NC}"
fi

# export_tree <tree-ish> <dest>: the tree's files as stored in git (raw blobs).
# .gitattributes (working-tree-encoding, filters, eol, export-ignore) is never
# applied, so content cannot be re-encoded past the scanners.
export_tree() {
    local treeish="$1" dest="$2" empty idx entry meta path mode type sha
    mkdir -p "$dest"
    empty="$(git hash-object -t tree /dev/null)"
    idx="$(mktemp "$WORK_DIR/index.XXXXXX")"
    if git --attr-source="$empty" rev-parse -q --verify HEAD >/dev/null 2>&1; then
        GIT_INDEX_FILE="$idx" git read-tree "$treeish" || return 1
        GIT_INDEX_FILE="$idx" GIT_LFS_SKIP_SMUDGE=1 git --attr-source="$empty" \
            -c core.autocrlf=false -c core.eol=lf -c core.attributesFile=/dev/null \
            checkout-index -a -f --prefix="$dest/" || return 1
    else
        git ls-tree -r -z --full-tree "$treeish" > "$idx" || return 1
        while IFS= read -r -d '' entry; do
            meta="${entry%%$'\t'*}"
            path="${entry#*$'\t'}"
            read -r mode type sha <<< "$meta"
            [ "$type" = blob ] && [ "$mode" != 120000 ] || continue
            case "/$path/" in */../*|*/./*|//*) return 1 ;; esac
            mkdir -p "$dest/$(dirname "$path")"
            git cat-file blob "$sha" > "$dest/$path" || return 1
        done < "$idx"
    fi
}

# =============================================================================
# MAIN EXECUTION
# =============================================================================

echo -e "${BLUE}🔒 mobhook Security Scan${NC}"
echo -e "${BLUE}═════════════════════════════════════════════════════════════${NC}"
for label in "${RANGE_LABELS[@]}"; do
    echo -e "${BLUE}📦 Scanning what is pushed for: $(json_str "$label")${NC}"
done
GITLEAKS_CONFIG=""
[ -f "$SCRIPT_DIR/gitleaks.toml" ] && GITLEAKS_CONFIG="$SCRIPT_DIR/gitleaks.toml"
MOBSF_CONFIG=""
[ -f "$SCRIPT_DIR/.mobsf" ] && MOBSF_CONFIG="$SCRIPT_DIR/.mobsf"
echo -e "${BLUE}⚙️  gitleaks config: $(if [ -n "$GITLEAKS_CONFIG" ]; then json_str "$(rel_path "$GITLEAKS_CONFIG")"; else echo "built-in defaults"; fi)${NC}"
echo -e "${BLUE}📄 Combined report: .hook-reports/security-scan-report.md${NC}"
echo ""

# =============================================================================
# [1/3] GITLEAKS: secrets in the pushed commits (and pushed trees/blobs)
# =============================================================================

echo -e "${BLUE}[1/3] Running Gitleaks — Secret Detection (pushed commits)...${NC}"
GITLEAKS_START=$(date +%s)
GITLEAKS_STATUS="✅ Pass"
GITLEAKS_ISSUES=0
GITLEAKS_EXIT_CODE=0
GITLEAKS_SCAN_ERROR=false
GL_RUN=0

echo "[]" > "$GITLEAKS_JSON"

# run_gitleaks <dir> <mode args...>: one gitleaks run into its own report.
# A non-zero exit without findings, an unusable report, or an ERR/FTL log line
# (e.g. gitleaks' internal `git log` failing) is a scan error.
run_gitleaks() {
    local dir="$1" part log rc=0
    shift
    GL_RUN=$((GL_RUN + 1))
    part="$WORK_DIR/gitleaks-$GL_RUN.json"
    log="$WORK_DIR/gitleaks-$GL_RUN.log"
    local args=("$@" --redact --no-banner --report-path "$part" --report-format json)
    [ -n "$GITLEAKS_CONFIG" ] && args+=(--config "$GITLEAKS_CONFIG")
    ( cd "$dir" && gitleaks "${args[@]}" ) > "$log" 2>&1 || rc=$?
    cat "$log"
    [ "$rc" -ne 0 ] && GITLEAKS_EXIT_CODE=$rc
    if grep -Eq '(^|[[:space:]])(ERR|FTL)[[:space:]]' <<< "$(sed $'s/\033\\[[0-9;]*m//g' "$log")"; then
        GITLEAKS_SCAN_ERROR=true
    fi
    if [ -s "$part" ] && jq -e 'type == "array"' "$part" >/dev/null 2>&1; then
        if [ "$rc" -ne 0 ] && [ "$(jq 'length' "$part")" -eq 0 ]; then
            GITLEAKS_SCAN_ERROR=true
        fi
    else
        GITLEAKS_SCAN_ERROR=true
        echo '[]' > "$part"
    fi
}

if $GITLEAKS_AVAILABLE; then
    for opts in ${LOG_OPTS[@]+"${LOG_OPTS[@]}"}; do
        # From the repo root with source ".": repo-relative paths/fingerprints
        run_gitleaks "$PROJECT_ROOT" git --log-opts="${opts}${MERGE_OPTS}" .
        # shellcheck disable=SC2086  # see LOG_OPTS
        for octopus in $(git rev-list --min-parents=3 $opts); do
            run_gitleaks "$PROJECT_ROOT" git --log-opts="-1 ${octopus} ${OCTOPUS_OPTS}" .
        done
    done
    o=0
    for obj in ${OBJECTS[@]+"${OBJECTS[@]}"}; do
        o=$((o + 1))
        read -r otype osha <<< "$obj"
        odir="$WORK_DIR/object-$o"
        if [ "$otype" = tree ]; then
            export_tree "$osha" "$odir" || GITLEAKS_SCAN_ERROR=true
        else
            mkdir -p "$odir" && git cat-file blob "$osha" > "$odir/pushed-blob-$osha" || GITLEAKS_SCAN_ERROR=true
        fi
        run_gitleaks "$odir" dir .
    done

    # Keep only what locates a finding: Secret/Match/Line could still hold part
    # of a secret; Author/Email and the commit Message (Signed-off-by,
    # Co-Authored-By trailers) are personal data
    if ! jq -s 'add | unique_by(.Fingerprint // tostring) | map(del(.Match, .Line, .Author, .Email, .Message) | .Secret = "REDACTED")' \
            "$WORK_DIR"/gitleaks-*.json > "$GITLEAKS_JSON" 2>/dev/null; then
        GITLEAKS_SCAN_ERROR=true
        echo "[]" > "$GITLEAKS_JSON"
    fi
    GITLEAKS_ISSUES=$(jq 'length' "$GITLEAKS_JSON" 2>/dev/null || echo 0)

    if [ "$GITLEAKS_SCAN_ERROR" = true ]; then
        GITLEAKS_STATUS="❌ Fail"
        TOTAL_FAILURES=$((TOTAL_FAILURES + 1))
        echo -e "${RED}❌ Gitleaks: scan failed (exit code $GITLEAKS_EXIT_CODE) or logged an error, no usable findings report — treated as failure${NC}"
    elif [ "$GITLEAKS_ISSUES" -gt 0 ]; then
        GITLEAKS_STATUS="❌ Fail"
        TOTAL_FAILURES=$((TOTAL_FAILURES + 1))
        echo -e "${RED}❌ Gitleaks: $GITLEAKS_ISSUES secret(s) detected in what is being pushed!${NC}"
        jq -r '.[] | "   - \(.RuleID | @json) in \(.File | @json):\(.StartLine) (commit \((.Commit // "")[0:12]))"' "$GITLEAKS_JSON" | head -20
        echo -e "${YELLOW}   Rewrite the commits to drop the secret (deleting it in a new commit is not enough) and rotate it.${NC}"
    else
        echo -e "${GREEN}✅ Gitleaks: No secrets found${NC}"
    fi
else
    GITLEAKS_STATUS="⚠️ Skipped"
fi

GITLEAKS_DURATION=$(( $(date +%s) - GITLEAKS_START ))
echo ""

# =============================================================================
# [2/3] SIGNING MATERIAL in what is pushed
# =============================================================================
# gitleaks cannot judge binary keystores/certificates:
#   - by name: files added in the pushed commits (--diff-filter=A per commit,
#     so added-then-deleted counts; --cc also lists files added by a merge
#     commit itself), ignoring trailing whitespace and one encoding suffix
#     (.b64 .base64 .txt)
#   - by content: blobs starting with the Java KeyStore (FEEDFEED) or JCEKS
#     (CECECECE) magic, whatever their name

echo -e "${BLUE}[2/3] Checking for signing material (.jks .keystore .bks .jceks .p12 .pfx .p8 .mobileprovision, keystore content)...${NC}"
SIGNING_STATUS="✅ Pass"
: > "$WORK_DIR/signing.lst"
: > "$WORK_DIR/magic-revs.txt"
SIGNING_ERROR=false

is_signing_file() {
    local n="$1" rc=1
    n="${n%"${n##*[![:space:]]}"}"
    shopt -s nocasematch
    case "$n" in
        *.b64|*.base64|*.txt) n="${n%.*}"; n="${n%"${n##*[![:space:]]}"}" ;;
    esac
    case "$n" in
        *.jks|*.keystore|*.bks|*.jceks|*.p12|*.pfx|*.p8|*.mobileprovision) rc=0 ;;
    esac
    shopt -u nocasematch
    return "$rc"
}

collect_signing_names() {  # NUL-separated paths on stdin
    local name
    while IFS= read -r -d '' name; do
        [ -n "$name" ] || continue
        if is_signing_file "$name"; then
            jq -n --arg n "$name" '$n' >> "$WORK_DIR/signing.lst"
        fi
    done
}

# blob_magic <object>: first four bytes as hex
blob_magic() {
    git cat-file blob "$1" 2>/dev/null | head -c 4 | od -An -tx1 | tr -d ' \n' || true
}

for opts in ${LOG_OPTS[@]+"${LOG_OPTS[@]}"}; do
    # shellcheck disable=SC2086  # see LOG_OPTS
    if ! git log -z --format= --name-only --diff-filter=A --no-renames --cc $opts > "$WORK_DIR/added.z" \
        || ! git rev-list $opts >> "$WORK_DIR/magic-revs.txt"; then
        SIGNING_ERROR=true
        continue
    fi
    collect_signing_names < "$WORK_DIR/added.z"
done
for obj in ${OBJECTS[@]+"${OBJECTS[@]}"}; do
    read -r otype osha <<< "$obj"
    if [ "$otype" = tree ]; then
        git ls-tree -r -z --name-only "$osha" | collect_signing_names
        echo "$osha" >> "$WORK_DIR/magic-revs.txt"
    else
        case "$(blob_magic "$osha")" in
            feedfeed|cececece) jq -n --arg n "pushed blob $osha" '$n + " (keystore content)"' >> "$WORK_DIR/signing.lst" ;;
        esac
    fi
done
# One git grep over the pushed commits/trees finds candidate blobs (a line
# starting with the magic); each candidate's first four bytes are then checked.
if [ -s "$WORK_DIR/magic-revs.txt" ]; then
    LC_ALL=C xargs git grep -l -z -e $'^\xfe\xed\xfe\xed' -e $'^\xce\xce\xce\xce' \
        < "$WORK_DIR/magic-revs.txt" > "$WORK_DIR/magic.z" 2>/dev/null || true
    while IFS= read -r -d '' hit; do
        case "$(blob_magic "$hit")" in
            feedfeed|cececece) jq -n --arg n "${hit#*:}" '$n + " (keystore content)"' >> "$WORK_DIR/signing.lst" ;;
        esac
    done < "$WORK_DIR/magic.z"
fi
jq -s 'unique' "$WORK_DIR/signing.lst" > "$SIGNING_JSON"
SIGNING_ISSUES=$(jq 'length' "$SIGNING_JSON")

if [ "$SIGNING_ERROR" = true ]; then
    SIGNING_STATUS="❌ Fail"
    TOTAL_FAILURES=$((TOTAL_FAILURES + 1))
    echo -e "${RED}❌ Could not list the files added in the pushed commits — treated as failure${NC}"
elif [ "$SIGNING_ISSUES" -gt 0 ]; then
    SIGNING_STATUS="❌ Fail"
    TOTAL_FAILURES=$((TOTAL_FAILURES + 1))
    echo -e "${RED}❌ Signing material in what is being pushed — do not commit it:${NC}"
    jq -r '.[] | "   - \(@json)"' "$SIGNING_JSON"
    echo -e "${YELLOW}   Remove it from the branch history and rotate it if it was ever pushed.${NC}"
else
    echo -e "${GREEN}✅ No signing material${NC}"
fi
echo ""

# =============================================================================
# [3/3] MOBSFSCAN: mobile security patterns in the pushed tip(s)
# =============================================================================
# Each pushed tip commit is exported (raw blobs, see export_tree) and scanned,
# so untracked and uncommitted files never affect the result.

echo -e "${BLUE}[3/3] Running mobsfscan — Mobile Security Patterns (pushed commits)...${NC}"
MOBSFSCAN_START=$(date +%s)
MOBSFSCAN_STATUS="✅ Pass"
MOBSFSCAN_ISSUES=0
MOBSFSCAN_EXIT_CODE=0
MOBSFSCAN_SCAN_ERROR=false

echo '{"results": {}, "errors": []}' > "$MOBSFSCAN_JSON"

if $MOBSFSCAN_AVAILABLE; then
    MOBSFSCAN_ARGS=(. --json)
    [ -n "$MOBSF_CONFIG" ] && MOBSFSCAN_ARGS+=(--config "$MOBSF_CONFIG")
    : > "$WORK_DIR/ms-tips.txt"
    for tip in ${TIPS[@]+"${TIPS[@]}"}; do
        grep -qxF "$tip" "$WORK_DIR/ms-tips.txt" || echo "$tip" >> "$WORK_DIR/ms-tips.txt"
    done
    m=0
    while IFS= read -r tip; do
        m=$((m + 1))
        tree="$WORK_DIR/ms-tree-$m"
        if ! export_tree "$tip" "$tree"; then
            MOBSFSCAN_SCAN_ERROR=true
            continue
        fi
        rc=0
        ( cd "$tree" && mobsfscan "${MOBSFSCAN_ARGS[@]}" ) > "$WORK_DIR/ms-raw-$m.json" 2> "$WORK_DIR/ms-err-$m.txt" || rc=$?
        [ "$rc" -ne 0 ] && MOBSFSCAN_EXIT_CODE=$rc
        # Bounded, sanitized stderr tail
        if [ -s "$WORK_DIR/ms-err-$m.txt" ]; then
            tail -n 10 "$WORK_DIR/ms-err-$m.txt" | LC_ALL=C tr -d '\000-\010\013-\037\177' | cut -c1-300
        fi
        # Usable = an object with a "results" object. mobsfscan exits 1 when it
        # has ERROR findings, so a non-zero exit with findings is not a crash.
        # Errors that are plain strings (e.g. "semgrep not found") or have
        # level "error" mean part of the scan did not run.
        if jq -e 'type == "object" and (.results | type == "object")' "$WORK_DIR/ms-raw-$m.json" >/dev/null 2>&1; then
            found=$(jq '[.results[] | (.files // []) | length] | add // 0' "$WORK_DIR/ms-raw-$m.json")
            fatal_errors=$(jq '[(.errors // [])[] | select(type == "string" or (type == "object" and ((.level // "") | ascii_downcase) == "error"))] | length' "$WORK_DIR/ms-raw-$m.json")
            if [ "$fatal_errors" -gt 0 ] || { [ "$rc" -ne 0 ] && [ "$found" -eq 0 ]; }; then
                MOBSFSCAN_SCAN_ERROR=true
            fi
        else
            MOBSFSCAN_SCAN_ERROR=true
            echo '{"results": {}, "errors": ["mobsfscan produced no usable report"]}' > "$WORK_DIR/ms-raw-$m.json"
        fi
    done < "$WORK_DIR/ms-tips.txt"

    if [ "$m" -gt 0 ]; then
        # Merge the per-tip reports; matched source text is never kept
        jq -s '{results: (reduce (.[] | .results | to_entries[]) as $e ({};
                    .[$e.key] = (if .[$e.key] == null then $e.value
                                 else .[$e.key] + {files: ((.[$e.key].files // []) + ($e.value.files // []))} end))),
                errors: [.[] | (.errors // [])[]]}
               | walk(if type == "object" then del(.match_string)
                        | (if has("file_path") then .file_path |= (tostring | ltrimstr("./")) else . end)
                      else . end)' "$WORK_DIR"/ms-raw-*.json > "$MOBSFSCAN_JSON"
    fi
    MOBSFSCAN_ISSUES=$(jq '[.results[] | (.files // []) | length] | add // 0' "$MOBSFSCAN_JSON")

    if [ "$MOBSFSCAN_SCAN_ERROR" = true ]; then
        echo -e "${RED}❌ mobsfscan: scan failed (exit code $MOBSFSCAN_EXIT_CODE) or reported scanner errors — treated as failure${NC}"
        MOBSFSCAN_STATUS="❌ Fail"
        TOTAL_FAILURES=$((TOTAL_FAILURES + 1))
    elif [ "$MOBSFSCAN_EXIT_CODE" -ne 0 ]; then
        echo -e "${RED}❌ mobsfscan: $MOBSFSCAN_ISSUES issue(s) detected!${NC}"
        jq -r '.results | to_entries[] | select(.value.files != null) | "   - \(.key | @json): \(.value.metadata.severity // "UNKNOWN")"' "$MOBSFSCAN_JSON" | head -20
        MOBSFSCAN_STATUS="❌ Fail"
        TOTAL_FAILURES=$((TOTAL_FAILURES + 1))
    elif [ "$MOBSFSCAN_ISSUES" -gt 0 ]; then
        echo -e "${YELLOW}⚠️  mobsfscan: $MOBSFSCAN_ISSUES warning(s)${NC}"
        MOBSFSCAN_STATUS="⚠️ Warnings"
    else
        echo -e "${GREEN}✅ mobsfscan: No issues found${NC}"
    fi
else
    MOBSFSCAN_STATUS="⚠️ Skipped"
fi

MOBSFSCAN_DURATION=$(( $(date +%s) - MOBSFSCAN_START ))

# =============================================================================
# COMBINED MARKDOWN REPORT
# =============================================================================

cat > "$REPORT_FILE" << EOF
# Security Scan Report

**Generated:** $TIMESTAMP
**Project:** $(basename "$PROJECT_ROOT" | tr -d '|`')
**Commit:** $(git rev-parse --short HEAD 2>/dev/null || echo "unknown")

---

## 📊 Summary

| Check | Status | Issues | Duration |
|-------|--------|--------|----------|
| Gitleaks (pushed commits) | $GITLEAKS_STATUS | $GITLEAKS_ISSUES | ${GITLEAKS_DURATION}s |
| Signing material | $SIGNING_STATUS | $SIGNING_ISSUES | - |
| mobsfscan | $MOBSFSCAN_STATUS | $MOBSFSCAN_ISSUES | ${MOBSFSCAN_DURATION}s |

**Result:** $(if [ $TOTAL_FAILURES -eq 0 ]; then echo "✅ All checks passed"; else echo "❌ $TOTAL_FAILURES check(s) failed"; fi)

---

## 🔐 Gitleaks - Secret Detection

EOF

if [ "$GITLEAKS_STATUS" = "⚠️ Skipped" ]; then
    printf '**Status:** Tool not installed (skipped with MOBHOOK_ALLOW_MISSING_SCANNERS=1)\n\n' >> "$REPORT_FILE"
elif [ "$GITLEAKS_SCAN_ERROR" = true ]; then
    printf '**Status:** %s\n\n❌ The scan failed or produced no usable report (gitleaks exit code: %s). Treated as a failure.\n\n' \
        "$GITLEAKS_STATUS" "$GITLEAKS_EXIT_CODE" >> "$REPORT_FILE"
elif [ "$GITLEAKS_ISSUES" -gt 0 ]; then
    {
        printf '**Status:** %s\n**Issues Found:** %s\n\n### Findings\n\n' "$GITLEAKS_STATUS" "$GITLEAKS_ISSUES"
        echo "| # | Rule | Commit | File | Line | Match (masked) |"
        echo "|---|------|--------|------|------|----------------|"
        jq -r "$JQ_MD"'to_entries | .[] | "| \(.key + 1) | \(.value.RuleID | md) | \((.value.Commit // "")[0:12] | md) | \(.value.File | md) | \(.value.StartLine | md) | [REDACTED] |"' "$GITLEAKS_JSON" | head -50
        if [ "$GITLEAKS_ISSUES" -gt 50 ]; then
            printf '\n*... and %s more findings. See the JSON report.*\n' "$((GITLEAKS_ISSUES - 50))"
        fi
        echo ""
    } >> "$REPORT_FILE"
else
    printf '**Status:** %s\n**Issues Found:** 0\n\n✅ No secrets or credentials detected in the pushed commits.\n\n' "$GITLEAKS_STATUS" >> "$REPORT_FILE"
fi

{
    echo "---"
    echo ""
    echo "## 🔏 Signing material"
    echo ""
    if [ "$SIGNING_ISSUES" -gt 0 ]; then
        jq -r "$JQ_MD"'.[] | "- `\(md)`"' "$SIGNING_JSON"
    else
        echo "✅ None added in the pushed commits."
    fi
    echo ""
    echo "---"
    echo ""
    echo "## 📱 mobsfscan - Mobile Security Patterns"
    echo ""
} >> "$REPORT_FILE"

if [ "$MOBSFSCAN_STATUS" = "⚠️ Skipped" ]; then
    printf '**Status:** Tool not installed (skipped with MOBHOOK_ALLOW_MISSING_SCANNERS=1)\n\n' >> "$REPORT_FILE"
elif [ "$MOBSFSCAN_SCAN_ERROR" = true ]; then
    printf '**Status:** %s\n\n❌ The scan failed or produced no usable report (mobsfscan exit code: %s). Treated as a failure.\n\n' \
        "$MOBSFSCAN_STATUS" "$MOBSFSCAN_EXIT_CODE" >> "$REPORT_FILE"
elif [ "$MOBSFSCAN_ISSUES" -gt 0 ]; then
    {
        printf '**Status:** %s\n**Issues Found:** %s\n\n### Findings\n\n' "$MOBSFSCAN_STATUS" "$MOBSFSCAN_ISSUES"
        echo "| # | Rule ID | Severity | File | Line | Match (masked) |"
        echo "|---|---------|----------|------|------|----------------|"
        jq -r "$JQ_MD"'.results | to_entries[] | select(.value.files != null) | .key as $rule | .value.metadata.severity as $sev | .value.files[]? | "| | \($rule | md) | \($sev // "UNKNOWN" | md) | \(.file_path | md) | \(.match_lines[0] | md) | [REDACTED] |"' "$MOBSFSCAN_JSON" | head -100
        if [ "$MOBSFSCAN_ISSUES" -gt 100 ]; then
            printf '\n*... and %s more findings. See the JSON report.*\n' "$((MOBSFSCAN_ISSUES - 100))"
        fi
        echo ""
    } >> "$REPORT_FILE"
else
    printf '**Status:** %s\n**Issues Found:** 0\n\n✅ No mobile security issues detected.\n\n' "$MOBSFSCAN_STATUS" >> "$REPORT_FILE"
fi

cat >> "$REPORT_FILE" << EOF
---

## 🔧 Configuration

| Tool | Config |
|------|--------|
| Gitleaks | $(if [ -n "$GITLEAKS_CONFIG" ]; then rel_path "$GITLEAKS_CONFIG" | tr -d '|`'; else echo "built-in defaults"; fi) |
| mobsfscan | $(if [ -n "$MOBSF_CONFIG" ]; then rel_path "$MOBSF_CONFIG" | tr -d '|`'; else echo "built-in defaults"; fi) |

*Generated by mobhook Security Hook*
EOF

# =============================================================================
# FINAL OUTPUT
# =============================================================================

secure_reports

echo ""
echo -e "${CYAN}═════════════════════════════════════════════════════════════${NC}"
echo -e "${CYAN}📄 Reports: .hook-reports/{gitleaks-report.json,signing-files.json,mobsfscan-report.json,security-scan-report.md}${NC}"
echo -e "${CYAN}═════════════════════════════════════════════════════════════${NC}"
echo ""

if [ $TOTAL_FAILURES -eq 0 ]; then
    echo -e "${GREEN}✅ Security checks passed!${NC}"
    echo ""
    exit 0
else
    echo -e "${RED}❌ $TOTAL_FAILURES security check(s) failed${NC}"
    echo -e "${RED}📄 Review the report: .hook-reports/security-scan-report.md${NC}"
    echo ""
    exit 1
fi
