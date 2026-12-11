#!/bin/bash
# =============================================================================
# Mobile Security Scan (local pre-push hook step)
# =============================================================================
# Scans what is being PUSHED, not the working tree:
#   1. gitleaks over the pushed commit range(s) (`gitleaks git`), so a secret
#      added in one commit and deleted in a later one is still caught, and
#      untracked / gitignored files (a local .env) never block a push
#   2. signing material (.jks .keystore .p12 .pfx .p8 .mobileprovision) added
#      in the pushed range(s)
#   3. mobsfscan (mobile security patterns) over the repository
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
# author name/email are dropped from the saved report; mobsfscan's matched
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
PROJECT_ROOT="$(git rev-parse --show-toplevel)" && PROJECT_ROOT="$(cd "$PROJECT_ROOT" && pwd -P)" || {
    echo -e "${RED}❌ Not inside a git repository — cannot determine project root${NC}" >&2
    exit 1
}
cd "$PROJECT_ROOT" || exit 1

REMOTE_NAME="${1:-}"

# =============================================================================
# TEMP FILES (private directory, always cleaned up)
# =============================================================================

WORK_DIR=""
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
# PUSHED RANGES
# =============================================================================

# LOG_OPTS[i] is a `git log` revision spec for one pushed ref
LOG_OPTS=()
RANGE_LABELS=()
RANGE_ERROR=""

REMOTES_OPT="--remotes"
case "$REMOTE_NAME" in
    '') ;;
    *[!A-Za-z0-9._/-]*) ;;   # a URL or odd name: exclude every remote-tracking ref
    *) if git remote 2>/dev/null | grep -qxF -- "$REMOTE_NAME"; then REMOTES_OPT="--remotes=$REMOTE_NAME"; fi ;;
esac

read_push_lines() {
    local local_ref local_sha remote_ref remote_sha
    while read -r local_ref local_sha remote_ref remote_sha _rest; do
        [ -n "${local_ref:-}" ] || continue
        if ! is_sha "${local_sha:-}" || ! is_sha "${remote_sha:-}"; then
            RANGE_ERROR="unexpected pre-push input line (not '<ref> <sha> <ref> <sha>')"
            continue
        fi
        if is_zero_sha "$local_sha"; then
            continue   # branch/tag deletion: nothing new to scan
        fi
        if ! is_zero_sha "$remote_sha" && git cat-file -e "${remote_sha}^{commit}" 2>/dev/null; then
            LOG_OPTS+=("${remote_sha}..${local_sha}")
        else
            # New branch, or the remote tip is not known locally: everything
            # not already on a remote-tracking branch
            LOG_OPTS+=("${local_sha} --not ${REMOTES_OPT}")
        fi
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
        RANGE_LABELS+=("${BASE_REF#refs/remotes/}..HEAD")
    else
        RANGE_ERROR="manual run: could not resolve origin/<default branch> (set BASE_BRANCH or run 'git fetch origin')"
    fi
fi

if [ -n "$RANGE_ERROR" ]; then
    echo -e "${RED}❌ $RANGE_ERROR — cannot tell what to scan${NC}"
    exit 1
fi
if [ "${#LOG_OPTS[@]}" -eq 0 ]; then
    echo -e "${GREEN}✅ Nothing to scan (only deletions are being pushed)${NC}"
    exit 0
fi

# Merge commits: show what a merge changed beyond the automatic merge (needs
# git >= 2.36); plain `git log -p` shows no diff for merges at all.
MERGE_OPTS=""
if git log -1 --format= --diff-merges=remerge HEAD >/dev/null 2>&1; then
    MERGE_OPTS=" --diff-merges=remerge"
else
    echo -e "${YELLOW}⚠️  git < 2.36: changes made inside merge commits are not scanned${NC}"
fi

# =============================================================================
# MAIN EXECUTION
# =============================================================================

echo -e "${BLUE}🔒 mobhook Security Scan${NC}"
echo -e "${BLUE}═════════════════════════════════════════════════════════════${NC}"
for label in "${RANGE_LABELS[@]}"; do
    echo -e "${BLUE}📦 Scanning pushed commits for: $(json_str "$label")${NC}"
done
GITLEAKS_CONFIG=""
[ -f "$SCRIPT_DIR/gitleaks.toml" ] && GITLEAKS_CONFIG="$SCRIPT_DIR/gitleaks.toml"
MOBSF_CONFIG=""
[ -f "$SCRIPT_DIR/.mobsf" ] && MOBSF_CONFIG="$SCRIPT_DIR/.mobsf"
echo -e "${BLUE}⚙️  gitleaks config: $(if [ -n "$GITLEAKS_CONFIG" ]; then json_str "$(rel_path "$GITLEAKS_CONFIG")"; else echo "built-in defaults"; fi)${NC}"
echo -e "${BLUE}📄 Combined report: .hook-reports/security-scan-report.md${NC}"
echo ""

# =============================================================================
# [1/3] GITLEAKS: secrets in the pushed commits
# =============================================================================

echo -e "${BLUE}[1/3] Running Gitleaks — Secret Detection (pushed commits)...${NC}"
GITLEAKS_START=$(date +%s)
GITLEAKS_STATUS="✅ Pass"
GITLEAKS_ISSUES=0
GITLEAKS_EXIT_CODE=0
GITLEAKS_SCAN_ERROR=false

echo "[]" > "$GITLEAKS_JSON"

if $GITLEAKS_AVAILABLE; then
    i=0
    for opts in "${LOG_OPTS[@]}"; do
        i=$((i + 1))
        part="$WORK_DIR/gitleaks-$i.json"
        GITLEAKS_ARGS=(git --log-opts="${opts}${MERGE_OPTS}" --redact --no-banner \
            --report-path "$part" --report-format json)
        [ -n "$GITLEAKS_CONFIG" ] && GITLEAKS_ARGS+=(--config "$GITLEAKS_CONFIG")
        # From the repo root with source ".": repo-relative paths/fingerprints
        gitleaks "${GITLEAKS_ARGS[@]}" . 2>&1
        rc=$?
        [ "$rc" -ne 0 ] && GITLEAKS_EXIT_CODE=$rc
        if [ -s "$part" ] && jq -e 'type == "array"' "$part" >/dev/null 2>&1; then
            if [ "$rc" -ne 0 ] && [ "$(jq 'length' "$part")" -eq 0 ]; then
                GITLEAKS_SCAN_ERROR=true
            fi
        else
            GITLEAKS_SCAN_ERROR=true
            echo '[]' > "$part"
        fi
    done

    # Keep only what locates a finding (Secret/Match/Line could still hold part
    # of a secret; Author/Email are personal data)
    if ! jq -s 'add | map(del(.Match, .Line, .Author, .Email) | .Secret = "REDACTED")' \
            "$WORK_DIR"/gitleaks-*.json > "$GITLEAKS_JSON" 2>/dev/null; then
        GITLEAKS_SCAN_ERROR=true
        echo "[]" > "$GITLEAKS_JSON"
    fi
    GITLEAKS_ISSUES=$(jq 'length' "$GITLEAKS_JSON" 2>/dev/null || echo 0)

    if [ "$GITLEAKS_SCAN_ERROR" = true ]; then
        GITLEAKS_STATUS="❌ Fail"
        TOTAL_FAILURES=$((TOTAL_FAILURES + 1))
        echo -e "${RED}❌ Gitleaks: scan failed (exit code $GITLEAKS_EXIT_CODE) with no usable findings report — treated as failure${NC}"
    elif [ "$GITLEAKS_ISSUES" -gt 0 ]; then
        GITLEAKS_STATUS="❌ Fail"
        TOTAL_FAILURES=$((TOTAL_FAILURES + 1))
        echo -e "${RED}❌ Gitleaks: $GITLEAKS_ISSUES secret(s) detected in the pushed commits!${NC}"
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
# [2/3] SIGNING MATERIAL added in the pushed commits
# =============================================================================
# By file name: gitleaks cannot judge binary keystores/certificates.
# --diff-filter=A per commit also catches a file added and later deleted;
# --cc also lists files added by a merge commit itself.

echo -e "${BLUE}[2/3] Checking for signing material (.jks .keystore .p12 .pfx .p8 .mobileprovision)...${NC}"
SIGNING_STATUS="✅ Pass"
: > "$WORK_DIR/signing.lst"
SIGNING_ERROR=false

is_signing_file() {
    local rc=1
    shopt -s nocasematch
    case "$1" in
        *.jks|*.keystore|*.p12|*.pfx|*.p8|*.mobileprovision) rc=0 ;;
    esac
    shopt -u nocasematch
    return "$rc"
}

for opts in "${LOG_OPTS[@]}"; do
    # shellcheck disable=SC2086  # opts is "<sha>..<sha>" or "<sha> --not --remotes[=name]"
    if ! git log -z --format= --name-only --diff-filter=A --no-renames --cc $opts > "$WORK_DIR/added.z"; then
        SIGNING_ERROR=true
        continue
    fi
    while IFS= read -r -d '' name; do
        [ -n "$name" ] || continue
        if is_signing_file "$name"; then
            jq -n --arg n "$name" '$n' >> "$WORK_DIR/signing.lst"
        fi
    done < "$WORK_DIR/added.z"
done
jq -s 'unique' "$WORK_DIR/signing.lst" > "$SIGNING_JSON"
SIGNING_ISSUES=$(jq 'length' "$SIGNING_JSON")

if [ "$SIGNING_ERROR" = true ]; then
    SIGNING_STATUS="❌ Fail"
    TOTAL_FAILURES=$((TOTAL_FAILURES + 1))
    echo -e "${RED}❌ Could not list the files added in the pushed commits — treated as failure${NC}"
elif [ "$SIGNING_ISSUES" -gt 0 ]; then
    SIGNING_STATUS="❌ Fail"
    TOTAL_FAILURES=$((TOTAL_FAILURES + 1))
    echo -e "${RED}❌ Signing material in the pushed commits — do not commit it:${NC}"
    jq -r '.[] | "   - \(@json)"' "$SIGNING_JSON"
    echo -e "${YELLOW}   Remove it from the branch history and rotate it if it was ever pushed.${NC}"
else
    echo -e "${GREEN}✅ No signing material${NC}"
fi
echo ""

# =============================================================================
# [3/3] MOBSFSCAN: mobile security patterns
# =============================================================================

echo -e "${BLUE}[3/3] Running mobsfscan — Mobile Security Patterns...${NC}"
MOBSFSCAN_START=$(date +%s)
MOBSFSCAN_STATUS="✅ Pass"
MOBSFSCAN_ISSUES=0
MOBSFSCAN_EXIT_CODE=0
MOBSFSCAN_SCAN_ERROR=false

echo '{"results": {}, "errors": []}' > "$MOBSFSCAN_JSON"

if $MOBSFSCAN_AVAILABLE; then
    MOBSFSCAN_ARGS=(. --json)
    [ -n "$MOBSF_CONFIG" ] && MOBSFSCAN_ARGS+=(--config "$MOBSF_CONFIG")

    # From the repo root with ".": repo-relative file paths
    mobsfscan "${MOBSFSCAN_ARGS[@]}" > "$WORK_DIR/mobsfscan-raw.json" 2>"$WORK_DIR/mobsfscan-warnings.txt"
    MOBSFSCAN_EXIT_CODE=$?

    # Bounded, sanitized stderr tail
    if [ -s "$WORK_DIR/mobsfscan-warnings.txt" ]; then
        tail -n 10 "$WORK_DIR/mobsfscan-warnings.txt" | LC_ALL=C tr -d '\000-\010\013-\037\177' | cut -c1-300
    fi

    # Usable = an object with a "results" object. mobsfscan exits 1 when it has
    # ERROR findings, so a non-zero exit with findings is not a crash. Errors
    # that are plain strings (e.g. "semgrep not found") or have level "error"
    # mean part of the scan did not run.
    if jq -e 'type == "object" and (.results | type == "object")' "$WORK_DIR/mobsfscan-raw.json" >/dev/null 2>&1; then
        # Matched source text is never kept
        jq 'walk(if type == "object" then del(.match_string)
                   | (if has("file_path") then .file_path |= (tostring | ltrimstr("./")) else . end)
                 else . end)' "$WORK_DIR/mobsfscan-raw.json" > "$MOBSFSCAN_JSON"
        MOBSFSCAN_ISSUES=$(jq '[.results[] | (.files // []) | length] | add // 0' "$MOBSFSCAN_JSON")
        MS_FATAL=$(jq '[(.errors // [])[] | select(type == "string" or (type == "object" and ((.level // "") | ascii_downcase) == "error"))] | length' "$MOBSFSCAN_JSON")
        if [ "$MS_FATAL" -gt 0 ]; then
            MOBSFSCAN_SCAN_ERROR=true
        elif [ "$MOBSFSCAN_EXIT_CODE" -ne 0 ] && [ "$MOBSFSCAN_ISSUES" -eq 0 ]; then
            MOBSFSCAN_SCAN_ERROR=true
        fi
    else
        MOBSFSCAN_SCAN_ERROR=true
    fi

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
