#!/bin/bash
# SC2016: single quotes around jq programs and literal "$token"/"${...}"
#         samples are intentional (no shell expansion wanted).
# SC2012: ls only lists mktemp-created directory names here.
# shellcheck disable=SC2016,SC2012
# =============================================================================
# Preset script tests (plain bash, no bats) — presets/**
# =============================================================================
# Covers presets/security/{script.sh,ci-security-scan.sh,gitleaks.toml,.mobsf}
# and presets/flutter-test/script.sh.
#
# Safety rules for this suite:
#   - Scanners and installers are STUBS (gitleaks, mobsfscan, semgrep, pipx,
#     brew, pip, pip3, curl) placed first on PATH / in the tool cache. Nothing
#     is installed, nothing touches the network.
#   - Everything is written inside one private mktemp -d directory (removed on
#     exit), under a parent directory named "build" on purpose (an absolute
#     parent folder named build/ must not disable the scan). TMPDIR is
#     redirected there for every script under test.
#   - Every fake secret is generated at RUNTIME from /dev/urandom; token
#     prefixes are split in this file so it holds no token-shaped literal.
#     Assertions look for random tails; no full value is ever printed.
#   - Tests that need the real gitleaks binary SKIP (with a message) if absent.
#
# Usage: bash tests/shell/presets/run_tests.sh   (exit 0 = all passed)
# =============================================================================

set -u

# Hooks/CI export variables that must not leak into the throwaway repos
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_PREFIX \
    BASE_BRANCH BITBUCKET_PR_DESTINATION_BRANCH BITBUCKET_BRANCH BITBUCKET_COMMIT \
    BITBUCKET_REPO_SLUG CONFIG_DIR SECURITY_TOOLS_DIR SECURITY_PYTHON \
    SECRET_SCAN_BLOCKING FAIL_ON_FINDINGS SCAN_RANGE_OPTIONAL MOBHOOK_ALLOW_MISSING_SCANNERS

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REAL_GIT="$(command -v git)"
EMAIL_RE='[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}'

REPO_ROOT="$(cd "$HERE/../../.." && pwd)"
PRESET_DIR="$REPO_ROOT/presets/security"
SCRIPT_SH="$PRESET_DIR/script.sh"
CI_SH="$PRESET_DIR/ci-security-scan.sh"
GITLEAKS_TOML="$PRESET_DIR/gitleaks.toml"
MOBSF_CFG="$PRESET_DIR/.mobsf"
FLUTTER_SH="$REPO_ROOT/presets/flutter-test/script.sh"

PINNED_GITLEAKS="$(sed -n 's/^GITLEAKS_VERSION="\(.*\)"$/\1/p' "$CI_SH")"
PINNED_SEMGREP="$(sed -n 's/^SEMGREP_VERSION="\(.*\)"$/\1/p' "$CI_SH")"
PINNED_MOBSFSCAN="$(sed -n 's/^MOBSFSCAN_VERSION="\(.*\)"$/\1/p' "$CI_SH")"

# Prefer the macOS system bash (3.2) so bash 3.2 compatibility is exercised
if [ -x /bin/bash ]; then BASH_BIN=/bin/bash; else BASH_BIN="$(command -v bash)"; fi

PASS=0
FAIL=0
SKIP=0

ok()   { PASS=$((PASS + 1)); echo "  PASS  $1"; }
bad()  { FAIL=$((FAIL + 1)); echo "  FAIL  $1${2:+ -- $2}"; }
skip() { SKIP=$((SKIP + 1)); echo "  SKIP  $1 -- $2"; }
section() { echo ""; echo "== $1"; }

assert_eq() {  # name expected actual
    if [ "$2" = "$3" ]; then ok "$1"; else bad "$1" "expected '$2', got '$3'"; fi
}
assert_ne() {  # name unexpected actual
    if [ "$2" != "$3" ]; then ok "$1"; else bad "$1" "did not expect '$3'"; fi
}
assert_contains() {  # name file needle
    if grep -qF -- "$3" "$2" 2>/dev/null; then ok "$1"; else bad "$1" "'$3' not found in $(basename "$2")"; fi
}
assert_not_contains() {  # name file needle  (needle is never printed: may be secret-shaped)
    if grep -qF -- "$3" "$2" 2>/dev/null; then bad "$1" "forbidden text present in $(basename "$2")"; else ok "$1"; fi
}

file_mode() {
    stat -c %a "$1" 2>/dev/null || stat -f %Lp "$1" 2>/dev/null
}

rnd() {  # rnd <len> [charset]
    LC_ALL=C tr -dc "${2:-A-Za-z0-9}" < /dev/urandom 2>/dev/null | head -c "$1"
}

gitc() {  # gitc <dir> <git args...>  — isolated from the user's hooks/signing
    local d="$1"; shift
    git -C "$d" -c core.hooksPath=/dev/null -c commit.gpgsign=false \
        -c user.name=tester -c user.email=tester@example.invalid "$@"
}

# ─── Sandbox ────────────────────────────────────────────────────────────────

if ! command -v jq >/dev/null 2>&1; then
    echo "jq is required to run these tests (real jq is used, not a stub)"
    exit 1
fi

TEST_BASE="$(mktemp -d "${TMPDIR:-/tmp}/mobhook-preset-tests.XXXXXX")" || exit 1
TEST_BASE="$(cd "$TEST_BASE" && pwd -P)"   # physical path, as git and the scripts report it
TEST_ROOT="$TEST_BASE/build"          # parent dir named build/ on purpose
mkdir -p "$TEST_ROOT"
cleanup_suite() { rm -rf "$TEST_BASE"; }
trap cleanup_suite EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# Fake dummy values, generated now (never real secrets)
FAKE_SECRET="FAKE_TEST_SECRET_$(rnd 12)"
FAKE_BODY="$(rnd 36)"
FAKE_GH_TOKEN="ghp""_${FAKE_BODY}"
ZERO_SHA="0000000000000000000000000000000000000000"

# Names the ORIGINAL scripts wrote to fixed /tmp paths
OLD_TMP_NAMES="/tmp/gitleaks-stdout.txt /tmp/mobsfscan-warnings.txt"
OLD_TMP_PRESENT=""
for f in $OLD_TMP_NAMES; do [ -e "$f" ] && OLD_TMP_PRESENT="$OLD_TMP_PRESENT $f"; done

# ─── Stub tools ─────────────────────────────────────────────────────────────

make_stubs() {  # bin_dir
    local bin="$1"
    mkdir -p "$bin"

    cat > "$bin/gitleaks" <<'STUB'
#!/bin/bash
echo "gitleaks $* [cwd=$PWD] [bin=$0]" >> "${STUB_LOG:-/dev/null}"
case "${1:-}" in
    version) echo "${STUB_GL_VERSION:-8.30.1}"; exit 0 ;;
esac
mode="${1:-}"
report=""; prev=""
for a in "$@"; do
    if [ "$prev" = "--report-path" ]; then report="$a"; fi
    prev="$a"
done
echo "stub-gitleaks: scanning ($mode)"
if [ "${STUB_GL_ERRLOG:-0}" = 1 ]; then
    printf '\033[90m2:36PM\033[0m \033[31mERR\033[0m [git] fatal: ambiguous argument: unknown revision\n'
fi
if [ -n "${STUB_GL_PIDFILE:-}" ]; then
    echo $$ > "$STUB_GL_PIDFILE"
    exec sleep 60
fi
src="${STUB_GL_REPORT_SRC:-}"; code="${STUB_GL_EXIT:-0}"
if [ "$mode" = git ]; then src="${STUB_GL_REPORT_GIT:-$src}"; code="${STUB_GL_EXIT_GIT:-$code}"; fi
if [ "$mode" = dir ]; then src="${STUB_GL_REPORT_DIR:-$src}"; code="${STUB_GL_EXIT_DIR:-$code}"; fi
if [ -n "$report" ]; then
    if [ "${STUB_GL_EMPTY:-0}" = 1 ]; then
        : > "$report"
    elif [ "${STUB_GL_NO_REPORT:-0}" = 1 ]; then
        :
    elif [ -n "$src" ]; then
        cp "$src" "$report"
    else
        echo "[]" > "$report"
    fi
fi
if [ "$code" -ne 0 ]; then
    echo "stub-gitleaks: leaks found (values redacted)"
fi
exit "$code"
STUB

    cat > "$bin/mobsfscan" <<'STUB'
#!/bin/bash
case "${1:-}" in
    --version|-v) echo "mobsfscan: v${STUB_MS_VERSION:-1.2.0} | stub"; exit 0 ;;
esac
echo "mobsfscan $* [cwd=$PWD]" >> "${STUB_LOG:-/dev/null}"
echo "mobsfscan-env: SEMGREP_ENABLE_VERSION_CHECK=${SEMGREP_ENABLE_VERSION_CHECK:-unset} SEMGREP_SEND_METRICS=${SEMGREP_SEND_METRICS:-unset} PYTHONSAFEPATH=${PYTHONSAFEPATH:-unset}" >> "${STUB_LOG:-/dev/null}"
targets=()
for a in "$@"; do
    case "$a" in -*) break ;; *) targets+=("$a") ;; esac
done
[ "${#targets[@]}" -gt 0 ] || targets=(.)
echo "mobsfscan-files: $(ls -A "${targets[@]}" | tr '\n' ' ')" >> "${STUB_LOG:-/dev/null}"
echo "mobsfscan-tmpdir: ${TMPDIR:-unset}" >> "${STUB_LOG:-/dev/null}"
if [ -n "${STUB_MS_FIND:-}" ]; then
    # one finding per matching file, like the real scanner
    files="$(grep -rlF -- "$STUB_MS_FIND" "${targets[@]}" | jq -R . | jq -s 'map({file_path: ., match_lines: [1]})')"
    if [ "$files" != "[]" ]; then
        printf '{"results":{"marker_rule":{"metadata":{"severity":"WARNING"},"files":%s}},"errors":[]}\n' "$files"
        exit 0
    fi
fi
if [ "${STUB_MS_ABS:-0}" = 1 ]; then
    # older mobsfscan: absolute file paths
    printf '{"results":{"abs_rule":{"metadata":{"severity":"WARNING"},"files":[{"file_path":"%s/%s/lib/Abs.kt","match_lines":[1]}]}},"errors":[]}\n' "$PWD" "${targets[0]}"
    exit 0
fi
if [ -n "${STUB_MS_STDERR_LINES:-}" ]; then
    i=0
    while [ "$i" -lt "$STUB_MS_STDERR_LINES" ]; do
        i=$((i + 1))
        printf 'warn line %s \033]0;forged\007 %s\n' "$i" "$(printf 'x%.0s' $(seq 1 400))" >&2
    done
fi
if [ -n "${STUB_MS_JSON_SRC:-}" ]; then
    cat "$STUB_MS_JSON_SRC"
elif [ "${STUB_MS_EMPTY:-0}" != 1 ]; then
    echo '{"results":{},"errors":[]}'
fi
exit "${STUB_MS_EXIT:-0}"
STUB

    cat > "$bin/semgrep" <<'STUB'
#!/bin/bash
echo "semgrep $* SEMGREP_ENABLE_VERSION_CHECK=${SEMGREP_ENABLE_VERSION_CHECK:-unset} SEMGREP_SEND_METRICS=${SEMGREP_SEND_METRICS:-unset}" >> "${STUB_LOG:-/dev/null}"
case "${1:-}" in --version) echo "${STUB_SG_VERSION:-1.172.0}" ;; esac
exit 0
STUB

    # python3.13: answers the version probe; "-m venv DIR" creates a stub venv
    # whose python logs "pip install ..." and, with STUB_PIP_CREATE=1,
    # "installs" semgrep/mobsfscan stubs reporting the pinned versions
    cat > "$bin/python3.13" <<'STUB'
#!/bin/bash
# Emulates CPython importing a module from the current directory: without
# -I, a pip/ or sitecustomize.py in the cwd would run (F1 attack)
echo "python cwd=$PWD args=$*" >> "${STUB_LOG:-/dev/null}"
if [ "${1:-}" != -I ] && { [ -e "$PWD/pip/__init__.py" ] || [ -e "$PWD/sitecustomize.py" ]; }; then
    echo "PWNED: imported from the scanned repo" >> "${STUB_LOG:-/dev/null}"
fi
[ "${1:-}" = -I ] && shift
if [ "${1:-}" = -c ]; then echo "3.13"; exit 0; fi
if [ "${1:-}" = -m ] && [ "${2:-}" = venv ]; then
    echo "venv ${3:-}" >> "${STUB_LOG:-/dev/null}"
    mkdir -p "$3/bin"
    cat > "$3/bin/python" <<'VPY'
#!/bin/bash
echo "pip $* [cwd=$PWD]" >> "${STUB_LOG:-/dev/null}"
if [ "${1:-}" != -I ] && [ -e "$PWD/pip/__init__.py" ]; then
    echo "PWNED: repo pip/ imported by the venv python" >> "${STUB_LOG:-/dev/null}"
fi
[ "${STUB_PIP_CREATE:-0}" = 1 ] || exit 1
d="$(cd "$(dirname "$0")" && pwd)"
printf '#!/bin/bash\necho %s\n' "${STUB_PIN_SEMGREP:-0}" > "$d/semgrep"
printf '#!/bin/bash\ncase "$1" in --version) echo "mobsfscan: v%s";; *) echo "{\\"results\\":{},\\"errors\\":[]}";; esac\n' "${STUB_PIN_MOBSFSCAN:-0}" > "$d/mobsfscan"
chmod +x "$d/semgrep" "$d/mobsfscan"
VPY
    chmod +x "$3/bin/python"
    exit 0
fi
exit 1
STUB

    # installers that must never really run: log the call and fail
    for t in brew pip pip3 pipx; do
        printf '#!/bin/bash\necho "%s $*" >> "${STUB_LOG:-/dev/null}"\nexit 1\n' "$t" > "$bin/$t"
    done
    # curl: logs and writes junk to -o (used to prove checksum verification)
    cat > "$bin/curl" <<'STUB'
#!/bin/bash
echo "curl $*" >> "${STUB_LOG:-/dev/null}"
out=""; prev=""
for a in "$@"; do [ "$prev" = "-o" ] && out="$a"; prev="$a"; done
[ -n "$out" ] && echo "not the real gitleaks archive" > "$out"
exit 0
STUB
    chmod +x "$bin"/*
}

sha256_file() {
    if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | awk '{print $1}'; else shasum -a 256 "$1" | awk '{print $1}'; fi
}
# The CI script's embedded hash lock and the stub gitleaks' own hash (the CI
# script only runs a gitleaks whose binary SHA-256 is pinned; the stub is
# accepted through the test-only MOBHOOK_TEST_GITLEAKS_BINARY_SHA256)
sed -n '/^python_lock() {/,/^}/p' "$CI_SH" > "$TEST_ROOT/python_lock.sh"
# shellcheck disable=SC1091
( . "$TEST_ROOT/python_lock.sh" && python_lock ) > "$TEST_ROOT/python-lock.txt"
PY_LOCK_SHA="$(sha256_file "$TEST_ROOT/python-lock.txt")"
make_stubs "$TEST_ROOT/stub-proto"
STUB_GL_SHA="$(sha256_file "$TEST_ROOT/stub-proto/gitleaks")"

# new_case <name>: sets CASE_DIR BIN TOOLS PROJ CASE_TMP STUB_LOG OUT C1 C2 PUSH
# PROJ is a git repo with commits C1 (also origin/main) and C2 (HEAD, main)
new_case() {
    CASE_DIR="$TEST_ROOT/$1"
    BIN="$CASE_DIR/bin"
    TOOLS="$CASE_DIR/tools"
    PROJ="$CASE_DIR/proj"
    CASE_TMP="$CASE_DIR/tmp"
    STUB_LOG="$CASE_DIR/stub.log"
    OUT="$CASE_DIR/out.txt"
    PUSH="$CASE_DIR/push.txt"
    mkdir -p "$PROJ" "$CASE_TMP" "$TOOLS/bin" "$TOOLS/python/bin"
    : > "$STUB_LOG"
    GL_SHA_OVERRIDE=""
    make_stubs "$BIN"
    cp "$BIN/gitleaks" "$TOOLS/bin/"
    cp "$BIN/mobsfscan" "$BIN/semgrep" "$TOOLS/python/bin/"
    echo "$PY_LOCK_SHA" > "$TOOLS/python/.mobhook-lock-sha256"
    git -C "$PROJ" init -q 2>/dev/null
    git -C "$PROJ" symbolic-ref HEAD refs/heads/main
    gitc "$PROJ" remote add origin "https://example.invalid/fake.git"
    echo "print('hello')" > "$PROJ/main.dart"
    gitc "$PROJ" add main.dart && gitc "$PROJ" commit -qm c1
    C1="$(git -C "$PROJ" rev-parse HEAD)"
    gitc "$PROJ" update-ref refs/remotes/origin/main "$C1"
    echo "print('world')" >> "$PROJ/main.dart"
    gitc "$PROJ" commit -qam c2
    C2="$(git -C "$PROJ" rev-parse HEAD)"
    echo "refs/heads/main $C2 refs/heads/main $C1" > "$PUSH"
}

commit_file() {  # commit_file <path> <content> — in $PROJ
    mkdir -p "$(dirname "$PROJ/$1")"
    printf '%s\n' "$2" > "$PROJ/$1"
    gitc "$PROJ" add -- "$1" && gitc "$PROJ" commit -qm "add $1"
}

# run_local [VAR=value ...] — script.sh as pre-push with $PUSH on stdin
run_local() {
    ( cd "$PROJ" && env PATH="$BIN:/usr/bin:/bin" TMPDIR="$CASE_TMP" STUB_LOG="$STUB_LOG" MOBHOOK_EXTRA_TOOL_DIRS= \
        ${1+"$@"} "$BASH_BIN" "$SCRIPT_SH" origin "https://example.invalid/fake.git" ) > "$OUT" 2>&1 < "$PUSH"
    RC=$?
}
# run_local_manual — script.sh by hand (empty stdin, no args)
run_local_manual() {
    ( cd "$PROJ" && env PATH="$BIN:/usr/bin:/bin" TMPDIR="$CASE_TMP" STUB_LOG="$STUB_LOG" MOBHOOK_EXTRA_TOOL_DIRS= \
        "$BASH_BIN" "$SCRIPT_SH" ) > "$OUT" 2>&1 < /dev/null
    RC=$?
}
# run_ci [VAR=value ...]
run_ci() {
    ( cd "$PROJ" && env PATH="$BIN:/usr/bin:/bin" TMPDIR="$CASE_TMP" STUB_LOG="$STUB_LOG" \
        SECURITY_TOOLS_DIR="$TOOLS" PROJECT_NAME=fake-proj BRANCH_NAME=main COMMIT_SHA=abc1234 \
        MOBHOOK_TEST_GITLEAKS_BINARY_SHA256="${GL_SHA_OVERRIDE:-$STUB_GL_SHA}" \
        STUB_PIN_SEMGREP="$PINNED_SEMGREP" STUB_PIN_MOBSFSCAN="$PINNED_MOBSFSCAN" \
        ${1+"$@"} "$BASH_BIN" "$CI_SH" ) > "$OUT" 2>&1 < /dev/null
    RC=$?
    SUM="$PROJ/.hook-reports/scan-summary.json"
}

# make_gl_report <file> <count> [file_field]  — gitleaks-shaped JSON
make_gl_report() {
    jq -n --argjson n "$2" --arg f "${3:-src/app.dart}" --arg s "$FAKE_SECRET" \
        '[range($n) | {RuleID:"github-pat", File:$f, StartLine:(. + 1), Commit:"abcdef0123456789",
          Match:("token = " + $s), Secret:$s, Line:("x " + $s), Author:"Fake Author", Email:"fake@example.invalid",
          Message:"fix\n\nSigned-off-by: Fake Person <fake.person@example.invalid>"}]' > "$1"
}

# make_ms_report <file> [file_path]  — mobsfscan-shaped JSON with the fake secret in match_string
make_ms_report() {
    jq -n --arg p "${2:-src/Login.kt}" --arg s "$FAKE_SECRET" \
        '{results:{android_hardcoded:{metadata:{severity:"ERROR",cwe:"CWE-798",description:"d"},files:[{file_path:$p,match_lines:[3],match_string:("val k = " + $s)}]}},errors:[]}' > "$1"
}

old_tmp_names_untouched() {  # name
    local f leaked=""
    for f in $OLD_TMP_NAMES; do
        case " $OLD_TMP_PRESENT " in
            *" $f "*) ;;
            *) [ -e "$f" ] && leaked="$leaked $f" ;;
        esac
    done
    if [ -z "$leaked" ]; then ok "$1"; else bad "$1" "fixed /tmp path created:$leaked"; fi
}

no_leftover_workdirs() {  # name
    local left
    left="$(ls -d "$CASE_TMP"/mobhook-* 2>/dev/null | wc -l | tr -d ' ')"
    assert_eq "$1" "0" "$left"
}

# ─── 0. Static checks ──────────────────────────────────────────────────────

section "Static: syntax, bash 3.2 compatibility, banned constructs"

for f in "$SCRIPT_SH" "$CI_SH" "$FLUTTER_SH" "${BASH_SOURCE[0]}"; do
    if "$BASH_BIN" -n "$f" 2>/dev/null; then ok "bash -n $(basename "$f")"; else bad "bash -n $f"; fi
done

for f in "$SCRIPT_SH" "$CI_SH"; do
    n="$(basename "$f")"
    code="$(grep -v '^[[:space:]]*#' "$f")"
    if printf '%s\n' "$code" | grep -Eq '(^|[^A-Za-z0-9_])eval[[:space:]]'; then bad "no eval in $n"; else ok "no eval in $n"; fi
    if printf '%s\n' "$code" | grep -Eq '/tmp/(gitleaks|mobsfscan)'; then bad "no fixed /tmp names in $n"; else ok "no fixed /tmp names in $n"; fi
    if printf '%s\n' "$code" | grep -Eq '\(\([[:space:]]*[A-Za-z_]+\+\+[[:space:]]*\)\)'; then bad "no ((x++)) in $n"; else ok "no ((x++)) in $n"; fi
    if printf '%s\n' "$code" | grep -Eq 'mapfile|readarray|declare -A|typeset -A|\$\{[A-Za-z_]+(,,|\^\^)\}'; then bad "bash 3.2: no bash4-only syntax in $n"; else ok "bash 3.2: no bash4-only syntax in $n"; fi
    if printf '%s\n' "$code" | grep -Eq '\|[[:space:]]*tee[[:space:]]'; then bad "no pipe to tee in $n"; else ok "no pipe to tee in $n"; fi
    if printf '%s\n' "$code" | grep -q -- '--redact'; then ok "--redact present in $n"; else bad "--redact present in $n"; fi
    if printf '%s\n' "$code" | grep -Eq -- '--no-git|detect --source'; then bad "#8 no working-tree --no-git scan in $n"; else ok "#8 no working-tree --no-git scan in $n"; fi
    if printf '%s\n' "$code" | grep -Eq -- '--source[= ]"?\$'; then bad "#2 no absolute --source in $n"; else ok "#2 no absolute --source in $n"; fi
    # installer COMMANDS (printed install hints inside strings are fine)
    if printf '%s\n' "$code" | grep -Eq '^[[:space:]]*(brew|pip3?) install|pipx reinstall|"\$install_fn"'; then bad "#11 no brew/pip install or unpinned pipx reinstall in $n"; else ok "#11 no brew/pip install or unpinned pipx reinstall in $n"; fi
    if printf '%s\n' "$code" | grep -q 'HOME/\.local/bin'; then bad "#11 no ~/.local/bin PATH prepend in $n"; else ok "#11 no ~/.local/bin PATH prepend in $n"; fi
done
if grep -qi jenkins "$SCRIPT_SH" "$CI_SH" "$GITLEAKS_TOML" "$MOBSF_CFG" "$FLUTTER_SH"; then bad "no Jenkins references left in presets"; else ok "no Jenkins references left in presets"; fi
if grep -Eq 'GIT_BRANCH|GIT_COMMIT' "$CI_SH"; then bad "no Jenkins-only GIT_BRANCH/GIT_COMMIT fallbacks"; else ok "no Jenkins-only GIT_BRANCH/GIT_COMMIT fallbacks"; fi
if grep -q '^set -uo pipefail' "$SCRIPT_SH"; then ok "script.sh has top-level set -uo pipefail"; else bad "script.sh has top-level set -uo pipefail"; fi
if grep -q '^set -euo pipefail' "$CI_SH"; then ok "ci has top-level set -euo pipefail"; else bad "ci has top-level set -euo pipefail"; fi
if grep -q '^umask 077' "$SCRIPT_SH" && grep -q '^umask 077' "$CI_SH"; then ok "umask 077 in both scripts"; else bad "umask 077 in both scripts"; fi
if grep -q 'interactive\|read -r answer\|</dev/tty' "$SCRIPT_SH"; then bad "#7 no interactive install prompt"; else ok "#7 no interactive install prompt"; fi

section "#11 ci-security-scan.sh pins exact versions and SHA-256 per os/arch"
case "$PINNED_GITLEAKS" in [0-9]*.[0-9]*.[0-9]*) ok "gitleaks version pinned ($PINNED_GITLEAKS)" ;; *) bad "gitleaks version pinned" ;; esac
case "$PINNED_SEMGREP" in [0-9]*.[0-9]*.[0-9]*) ok "semgrep version pinned ($PINNED_SEMGREP)" ;; *) bad "semgrep version pinned" ;; esac
case "$PINNED_MOBSFSCAN" in [0-9]*.[0-9]*.[0-9]*) ok "mobsfscan version pinned ($PINNED_MOBSFSCAN)" ;; *) bad "mobsfscan version pinned" ;; esac
for v in DARWIN_ARM64 DARWIN_X64 LINUX_ARM64 LINUX_X64; do
    if grep -Eq "^GITLEAKS_SHA256_${v}=\"[0-9a-f]{64}\"$" "$CI_SH"; then ok "SHA-256 pinned for $v"; else bad "SHA-256 pinned for $v"; fi
done
if grep -q -- '--require-hashes --no-deps --only-binary=:all:' "$CI_SH"; then ok "#B10 Python tools installed only from the hash lock"; else bad "#B10 Python tools installed only from the hash lock"; fi
if grep -Eq '^[a-z0-9_.-]+==[^ ]+ --hash=sha256:[0-9a-f]{64}' "$TEST_ROOT/python-lock.txt" && \
   ! grep -Ev '^[A-Za-z0-9_.-]+==[^ ]+( ;[^-]*)? --hash=sha256:' "$TEST_ROOT/python-lock.txt" | grep -q .; then
    ok "#B10 every locked requirement is pinned with hashes"
else
    bad "#B10 every locked requirement is pinned with hashes"
fi
for pkg in "semgrep==$PINNED_SEMGREP" "mobsfscan==$PINNED_MOBSFSCAN"; do
    if grep -q "^$pkg " "$TEST_ROOT/python-lock.txt"; then ok "#B10 lock pins $pkg"; else bad "#B10 lock pins $pkg"; fi
done
for v in DARWIN_ARM64 DARWIN_X64 LINUX_ARM64 LINUX_X64; do
    if grep -Eq "^GITLEAKS_BINARY_SHA256_${v}=\"[0-9a-f]{64}\"$" "$CI_SH"; then ok "#B4 gitleaks binary SHA-256 pinned for $v"; else bad "#B4 gitleaks binary SHA-256 pinned for $v"; fi
done
if grep -v '^[[:space:]]*#' "$CI_SH" | grep -Eq '(^|[[:space:]])export PATH=|^[[:space:]]*PATH='; then bad "#B4 ci never changes its own PATH"; else ok "#B4 ci never changes its own PATH"; fi
if command -v shellcheck >/dev/null 2>&1; then
    for f in "$SCRIPT_SH" "$CI_SH" "$FLUTTER_SH"; do
        if shellcheck -x "$f" >/dev/null 2>&1; then ok "shellcheck -x clean: $(basename "$f")"; else bad "shellcheck -x clean: $f" "$(shellcheck -x -f gcc "$f" 2>&1 | head -3)"; fi
    done
else
    skip "shellcheck" "shellcheck not installed"
fi

section "#17 flutter-test/script.sh"
assert_eq "flutter-test starts with #!/bin/bash" "#!/bin/bash" "$(head -1 "$FLUTTER_SH")"
if grep -q '^set -euo pipefail' "$FLUTTER_SH"; then ok "flutter-test has set -euo pipefail"; else bad "flutter-test has set -euo pipefail"; fi
FT="$TEST_ROOT/flutter_test"; mkdir -p "$FT/bin"
printf '#!/bin/bash\necho "flutter $*" >> "%s/log"\nexit "${STUB_FLUTTER_EXIT:-0}"\n' "$FT" > "$FT/bin/flutter"; chmod +x "$FT/bin/flutter"
( env PATH="$FT/bin:/usr/bin:/bin" STUB_FLUTTER_EXIT=3 "$BASH_BIN" "$FLUTTER_SH" origin https://example.invalid/x ) >/dev/null 2>&1 < /dev/null
assert_eq "flutter-test propagates the test exit code" "3" "$?"
( env PATH="$FT/bin:/usr/bin:/bin" "$BASH_BIN" "$FLUTTER_SH" origin https://example.invalid/x ) >/dev/null 2>&1 < /dev/null
assert_eq "flutter-test passes when tests pass" "0" "$?"
assert_contains "flutter-test runs 'flutter test' without the hook args" "$FT/log" "flutter test"
assert_not_contains "flutter-test does not forward the remote name" "$FT/log" "origin"

# ─── 1. script.sh — gate behaviour ─────────────────────────────────────────

section "script.sh: secret gate fails closed"

new_case s1_findings
make_gl_report "$CASE_DIR/gl.json" 1
run_local STUB_GL_EXIT=1 STUB_GL_REPORT_SRC="$CASE_DIR/gl.json"
assert_eq "gitleaks exit 1 + finding => script exits 1" "1" "$RC"
assert_contains "console reports the secret detection" "$OUT" "1 secret(s) detected"
MD="$PROJ/.hook-reports/security-scan-report.md"
assert_contains "report still written after first failure" "$MD" "1 check(s) failed"
assert_contains "markdown status is Fail" "$MD" "❌ Fail"

new_case s1_clean
run_local
assert_eq "clean => exit 0" "0" "$RC"
assert_contains "clean run says no secrets" "$OUT" "No secrets found"
assert_contains "clean report says all passed" "$PROJ/.hook-reports/security-scan-report.md" "All checks passed"

new_case s1_empty_report
run_local STUB_GL_EXIT=2 STUB_GL_EMPTY=1
assert_eq "exit 2 + empty report => exit 1" "1" "$RC"
assert_contains "empty report is named as scan failure" "$OUT" "scan failed (exit code 2)"
assert_contains "markdown explains the failure" "$PROJ/.hook-reports/security-scan-report.md" "scan failed or produced no usable report"
assert_not_contains "markdown does not claim clean on failure" "$PROJ/.hook-reports/security-scan-report.md" "No secrets or credentials detected"

new_case s1_untouched_report
run_local STUB_GL_EXIT=3 STUB_GL_NO_REPORT=1
assert_eq "exit 3 + report never written => exit 1" "1" "$RC"

new_case s1_garbage_report
echo "this is not json" > "$CASE_DIR/garbage.json"
run_local STUB_GL_REPORT_SRC="$CASE_DIR/garbage.json"
assert_eq "exit 0 + unparseable report => exit 1 (fail closed)" "1" "$RC"

new_case s1_crash_after_findings
make_gl_report "$CASE_DIR/gl.json" 0
run_local STUB_GL_EXIT=1 STUB_GL_REPORT_SRC="$CASE_DIR/gl.json"
assert_eq "gitleaks non-zero exit with an empty findings list => exit 1" "1" "$RC"

section "#7b script.sh: GUI clients with a minimal PATH"

new_case s7b_gui_path
mkdir -p "$CASE_DIR/brewbin"
mv "$BIN/gitleaks" "$CASE_DIR/brewbin/gitleaks"
run_local MOBHOOK_EXTRA_TOOL_DIRS="relative/dir $CASE_DIR/brewbin"
assert_eq "#7b scanner found in a standard install dir outside PATH => exit 0" "0" "$RC"
assert_contains "#7b gitleaks reported as found" "$OUT" "gitleaks found"

new_case s7b_no_shadowing
mkdir -p "$CASE_DIR/brewbin"
printf '#!/bin/bash\necho SHADOWED >> "%s"\nexit 0\n' "$STUB_LOG" > "$CASE_DIR/brewbin/gitleaks"
chmod +x "$CASE_DIR/brewbin/gitleaks"
run_local MOBHOOK_EXTRA_TOOL_DIRS="$CASE_DIR/brewbin"
assert_not_contains "#7b extra dirs are appended: the PATH scanner wins" "$STUB_LOG" "SHADOWED"

section "#7 script.sh: missing scanners fail (no install from a hook)"

new_case s7_no_gitleaks
rm -f "$BIN/gitleaks"
run_local
assert_eq "#7 missing gitleaks (non-TTY pre-push) => exit 1" "1" "$RC"
assert_contains "#7 exact install command printed" "$OUT" "Install: brew install gitleaks"
assert_contains "#7 opt-out documented in the message" "$OUT" "MOBHOOK_ALLOW_MISSING_SCANNERS=1"
assert_not_contains "#7 nothing was installed (brew not called)" "$STUB_LOG" "brew"

new_case s7_no_mobsfscan
rm -f "$BIN/mobsfscan"
run_local
assert_eq "#7 missing mobsfscan => exit 1" "1" "$RC"
assert_contains "#7 mobsfscan install command is pinned" "$OUT" "mobsfscan==$PINNED_MOBSFSCAN"
assert_not_contains "#7 pip not called" "$STUB_LOG" "pip"

new_case s7_no_semgrep
rm -f "$BIN/semgrep"
run_local
assert_eq "#7 missing semgrep (mobsfscan needs it) => exit 1" "1" "$RC"

new_case s7_allow_missing
rm -f "$BIN/gitleaks" "$BIN/mobsfscan"
run_local MOBHOOK_ALLOW_MISSING_SCANNERS=1
assert_eq "#7 MOBHOOK_ALLOW_MISSING_SCANNERS=1 => skipped, exit 0" "0" "$RC"
assert_contains "#7 skip is visible" "$OUT" "skipped (MOBHOOK_ALLOW_MISSING_SCANNERS=1)"

new_case s7_tty_stdin_no_prompt
rm -f "$BIN/gitleaks"
if command -v script >/dev/null 2>&1 && script -q /dev/null true >/dev/null 2>&1; then
    ( cd "$PROJ" && env PATH="$BIN:/usr/bin:/bin" TMPDIR="$CASE_TMP" MOBHOOK_EXTRA_TOOL_DIRS= script -q /dev/null "$BASH_BIN" "$SCRIPT_SH" ) > "$OUT" 2>&1 < /dev/null
    assert_contains "#7 with a terminal, still no install prompt" "$OUT" "Install: brew install gitleaks"
    assert_not_contains "#7 no 'Install now?' prompt" "$OUT" "Install now"
else
    skip "#7 terminal run" "script(1) not usable here"
fi

section "#8 script.sh: scans the PUSHED range(s) from pre-push stdin"

new_case s8_update
run_local
assert_contains "#8 existing branch: --log-opts=<remote>..<local>" "$STUB_LOG" "--log-opts=${C1}..${C2}"
assert_contains "#8 gitleaks runs in git mode" "$STUB_LOG" "gitleaks git "
assert_contains "#8 gitleaks runs from the repo root" "$STUB_LOG" "[cwd=$PROJ]"
assert_not_contains "#2 gitleaks gets no absolute source path" "$STUB_LOG" " $PROJ "

new_case s8_new_branch
echo "refs/heads/feat $C2 refs/heads/feat $ZERO_SHA" > "$PUSH"
run_local
assert_contains "#8 new branch: <local> --not --remotes=<remote>" "$STUB_LOG" "--log-opts=${C2} --not --remotes=origin"

new_case s8_unknown_remote_sha
echo "refs/heads/main $C2 refs/heads/main 1111111111111111111111111111111111111111" > "$PUSH"
run_local
assert_contains "#8 unknown remote tip: falls back to --not --remotes" "$STUB_LOG" "--log-opts=${C2} --not --remotes=origin"

new_case s8_two_refs
printf 'refs/heads/main %s refs/heads/main %s\nrefs/heads/feat %s refs/heads/feat %s\n' "$C2" "$C1" "$C2" "$ZERO_SHA" > "$PUSH"
run_local
assert_eq "#8 two pushed refs => two gitleaks runs" "2" "$(grep -c '^gitleaks git ' "$STUB_LOG")"

new_case s8_delete_only
echo "(delete) $ZERO_SHA refs/heads/old $C1" > "$PUSH"
run_local
assert_eq "#8 delete-only push => exit 0" "0" "$RC"
assert_contains "#8 delete-only push says nothing to scan" "$OUT" "Nothing to scan"
assert_not_contains "#8 delete-only push runs no scanner" "$STUB_LOG" "gitleaks git"

new_case s8_garbage_stdin
echo "this is not a pre-push line" > "$PUSH"
run_local
assert_eq "#8 unparseable pre-push stdin => exit 1" "1" "$RC"

new_case s8_manual
run_local_manual
assert_eq "#8 manual run with origin/main => exit 0" "0" "$RC"
assert_contains "#8 manual run scans origin/main..HEAD" "$STUB_LOG" "--log-opts=${C1}..${C2}"

new_case s8_manual_no_base
git -C "$PROJ" update-ref -d refs/remotes/origin/main
run_local_manual
assert_eq "#8 manual run without origin/<default> => exit 1" "1" "$RC"
assert_contains "#8 manual run explains the missing base" "$OUT" "could not resolve origin/<default branch>"

section "script.sh: mobsfscan + combined failure accounting"

new_case ms_findings
make_ms_report "$CASE_DIR/ms.json"
run_local STUB_MS_EXIT=1 STUB_MS_JSON_SRC="$CASE_DIR/ms.json"
assert_eq "#c local mobsfscan ERROR finding is reported but does not block (exit 0)" "0" "$RC"
assert_contains "#c local mobsfscan finding is visible" "$OUT" "android_hardcoded"
run_local STUB_MS_EXIT=1 STUB_MS_JSON_SRC="$CASE_DIR/ms.json" FAIL_ON_FINDINGS=1
assert_eq "#c local FAIL_ON_FINDINGS=1 + mobsfscan finding => exit 1" "1" "$RC"
assert_not_contains "#14 local mobsfscan JSON keeps no match_string" "$PROJ/.hook-reports/mobsfscan-report.json" "match_string"
assert_not_contains "#14 local mobsfscan JSON keeps no matched source" "$PROJ/.hook-reports/mobsfscan-report.json" "$FAKE_SECRET"
assert_contains "#F1 local mobsfscan runs on the exported tree, from the private work dir" "$STUB_LOG" "mobsfscan ms-tree-1 --json"

new_case ms_crash
run_local STUB_MS_EXIT=2 STUB_MS_EMPTY=1
assert_eq "#6 mobsfscan exit 2 + empty output => exit 1" "1" "$RC"
assert_contains "mobsfscan crash named" "$OUT" "scan failed (exit code 2)"

new_case ms_semgrep_missing_error
echo '{"results":{},"errors":["semgrep not found. Install with: pip install semgrep"]}' > "$CASE_DIR/ms.json"
run_local STUB_MS_JSON_SRC="$CASE_DIR/ms.json"
assert_eq "#6 mobsfscan exit 0 but 'semgrep not found' error => exit 1" "1" "$RC"

new_case both_fail
make_gl_report "$CASE_DIR/gl.json" 1
make_ms_report "$CASE_DIR/ms.json"
run_local STUB_GL_EXIT=1 STUB_GL_REPORT_SRC="$CASE_DIR/gl.json" STUB_MS_EXIT=1 STUB_MS_JSON_SRC="$CASE_DIR/ms.json" FAIL_ON_FINDINGS=1
assert_eq "both tools failing => exit 1" "1" "$RC"
assert_contains "counter reaches 2" "$PROJ/.hook-reports/security-scan-report.md" "2 check(s) failed"

new_case stale_local_report
mkdir -p "$PROJ/.hook-reports"
echo '[{"RuleID":"stale"}]' > "$PROJ/.hook-reports/gitleaks-report.json"
rm -f "$BIN/gitleaks"
run_local MOBHOOK_ALLOW_MISSING_SCANNERS=1
assert_not_contains "#10 stale local gitleaks report removed" "$PROJ/.hook-reports/gitleaks-report.json" "stale"

# ─── 2. Temp files ─────────────────────────────────────────────────────────

section "script.sh: private temp dir, cleaned on exit and on signals"

new_case tmp_normal
run_local
assert_eq "normal run exits 0" "0" "$RC"
no_leftover_workdirs "no temp dir left after normal exit"
old_tmp_names_untouched "old fixed /tmp names not created (normal run)"

new_case tmp_fail
make_gl_report "$CASE_DIR/gl.json" 1
run_local STUB_GL_EXIT=1 STUB_GL_REPORT_SRC="$CASE_DIR/gl.json"
no_leftover_workdirs "no temp dir left after failing run"

signal_case() {  # <INT|TERM> <expected rc>
    local sig="$1" want="$2" i pid glpid wd mode
    new_case "tmp_sig_$sig"
    ( cd "$PROJ" && exec env PATH="$BIN:/usr/bin:/bin" TMPDIR="$CASE_TMP" STUB_LOG="$STUB_LOG" \
        STUB_GL_PIDFILE="$CASE_DIR/gl.pid" MOBHOOK_EXTRA_TOOL_DIRS= \
        perl -e '$SIG{INT}="DEFAULT"; $SIG{TERM}="DEFAULT"; exec @ARGV' "$BASH_BIN" "$SCRIPT_SH" origin x ) \
        > "$OUT" 2>&1 < "$PUSH" &
    pid=$!
    for i in $(seq 1 100); do
        [ -s "$CASE_DIR/gl.pid" ] && break
        sleep 0.1
    done
    if [ ! -s "$CASE_DIR/gl.pid" ]; then
        bad "SIG$sig: script reached the (stub) gitleaks step"; kill -9 "$pid" 2>/dev/null; return
    fi
    glpid="$(cat "$CASE_DIR/gl.pid")"
    wd="$(ls -d "$CASE_TMP"/mobhook-security.* 2>/dev/null | head -1)"
    if [ -n "$wd" ] && [ -d "$wd" ]; then ok "SIG$sig: temp dir exists mid-run"; else bad "SIG$sig: temp dir exists mid-run"; fi
    mode="$(file_mode "$wd")"
    assert_eq "temp dir is private (0700) mid-run" "700" "$mode"
    kill "-$sig" "$pid" 2>/dev/null
    kill "-$sig" "$glpid" 2>/dev/null
    for i in $(seq 1 100); do
        kill -0 "$pid" 2>/dev/null || break
        sleep 0.1
    done
    if kill -0 "$pid" 2>/dev/null; then
        bad "SIG$sig: script terminated"; kill -9 "$pid" 2>/dev/null; kill -9 "$glpid" 2>/dev/null
    else
        wait "$pid"; RC=$?
        assert_eq "SIG$sig: exit status" "$want" "$RC"
    fi
    no_leftover_workdirs "temp dir removed after SIG$sig mid-run"
    old_tmp_names_untouched "old fixed /tmp names not created (SIG$sig)"
}

if command -v perl >/dev/null 2>&1; then
    signal_case TERM 143
    signal_case INT 130
else
    skip "signal cleanup" "perl not available to un-ignore signals for a background job"
fi

# ─── 3. No raw secrets, file modes ─────────────────────────────────────────

section "script.sh: no raw secret in console, markdown or JSON; modes 600"

new_case s4_secret
make_gl_report "$CASE_DIR/gl.json" 3
make_ms_report "$CASE_DIR/ms.json"
run_local STUB_GL_EXIT=1 STUB_GL_REPORT_SRC="$CASE_DIR/gl.json" STUB_MS_EXIT=1 STUB_MS_JSON_SRC="$CASE_DIR/ms.json"
MD="$PROJ/.hook-reports/security-scan-report.md"
GLJ="$PROJ/.hook-reports/gitleaks-report.json"
assert_not_contains "console has no raw secret" "$OUT" "$FAKE_SECRET"
assert_not_contains "markdown has no raw secret" "$MD" "$FAKE_SECRET"
assert_not_contains "#4 saved gitleaks JSON drops Secret/Match/Line values" "$GLJ" "$FAKE_SECRET"
assert_not_contains "#9 saved gitleaks JSON drops author email (PII)" "$GLJ" "fake@example.invalid"
assert_not_contains "#9 saved gitleaks JSON drops author name (PII)" "$GLJ" "Fake Author"
assert_contains "markdown shows masked marker" "$MD" "[REDACTED]"
assert_contains "markdown still lists rule id" "$MD" "github-pat"
assert_contains "markdown still lists file" "$MD" "src/app.dart"
assert_contains "gitleaks invoked with --redact" "$STUB_LOG" "--redact"
assert_eq "gitleaks-report.json mode" "600" "$(file_mode "$GLJ")"
assert_eq "mobsfscan-report.json mode" "600" "$(file_mode "$PROJ/.hook-reports/mobsfscan-report.json")"
assert_eq "markdown report mode" "600" "$(file_mode "$MD")"
assert_eq "reports dir mode (umask 077)" "700" "$(file_mode "$PROJ/.hook-reports")"
assert_not_contains "#9 markdown has no absolute path" "$MD" "$TEST_ROOT"

section "#13 script.sh: markdown/console injection is neutralised"

new_case s8_inject
make_gl_report "$CASE_DIR/gl.json" 1 "src/a|b\`c\`
INJECT.dart"
make_ms_report "$CASE_DIR/ms.json" 'p/we|ird`x`
NAME.kt'
run_local STUB_GL_EXIT=1 STUB_GL_REPORT_SRC="$CASE_DIR/gl.json" STUB_MS_EXIT=1 STUB_MS_JSON_SRC="$CASE_DIR/ms.json"
MD="$PROJ/.hook-reports/security-scan-report.md"
ROW="$(grep '^| 1 | github-pat' "$MD" | head -1)"
assert_eq "gitleaks row has exactly 7 cell separators" "7" "$(printf '%s' "$ROW" | tr -cd '|' | wc -c | tr -d ' ')"
case "$ROW" in *'`'*) bad "gitleaks row has no backticks" ;; *) ok "gitleaks row has no backticks" ;; esac
if grep -q '^INJECT' "$MD"; then bad "newline in File cannot start a new markdown line"; else ok "newline in File cannot start a new markdown line"; fi
if grep -q '^INJECT' "$OUT"; then bad "#13 newline in File cannot forge a console line"; else ok "#13 newline in File cannot forge a console line"; fi
MROW="$(grep '^| | android_hardcoded' "$MD" | head -1)"
assert_eq "mobsfscan row has exactly 7 cell separators" "7" "$(printf '%s' "$MROW" | tr -cd '|' | wc -c | tr -d ' ')"
if grep -q '^NAME' "$MD"; then bad "newline in mobsf file cannot start a new line"; else ok "newline in mobsf file cannot start a new line"; fi

# ─── 4. ci-security-scan.sh ────────────────────────────────────────────────

section "#5 ci-security-scan.sh: secrets block by default"

new_case ci_default
make_gl_report "$CASE_DIR/gl.json" 7
make_ms_report "$CASE_DIR/ms.json"
run_ci STUB_GL_EXIT_GIT=1 STUB_GL_REPORT_GIT="$CASE_DIR/gl.json" STUB_MS_EXIT=1 STUB_MS_JSON_SRC="$CASE_DIR/ms.json"
assert_eq "#5 gitleaks findings => exit 1 by default" "1" "$RC"
assert_eq "summary status fail" "fail" "$(jq -r .status "$SUM")"
assert_eq "summary totalFailures (gitleaks + mobsfscan)" "2" "$(jq -r .totalFailures "$SUM")"
assert_eq "summary blocking true" "true" "$(jq -r .blocking "$SUM")"
assert_not_contains "ci console has no raw secret" "$OUT" "$FAKE_SECRET"
assert_not_contains "scan-summary.json has no raw secret" "$SUM" "$FAKE_SECRET"
assert_not_contains "#4 ci gitleaks JSON has no raw secret" "$PROJ/.hook-reports/gitleaks-report.json" "$FAKE_SECRET"
assert_not_contains "#9 ci gitleaks JSON has no author email" "$PROJ/.hook-reports/gitleaks-report.json" "fake@example.invalid"
assert_contains "ci console says values are redacted" "$OUT" "values redacted"
assert_contains "ci gitleaks invoked with --redact" "$STUB_LOG" "--redact"
assert_eq "ci gitleaks-report.json mode" "600" "$(file_mode "$PROJ/.hook-reports/gitleaks-report.json")"
assert_eq "ci scan-summary.json mode" "600" "$(file_mode "$SUM")"
assert_eq "ci reports dir mode" "700" "$(file_mode "$PROJ/.hook-reports")"
if jq -r .gitleaks.summary "$SUM" | grep -q '^\.\.\. and 2 more$'; then ok "summary uses a real newline before '... and N more'"; else bad "summary uses a real newline before '... and N more'"; fi
case "$(jq -r .gitleaks.summary "$SUM")" in *'\n'*) bad "no literal \\n in summary" ;; *) ok "no literal \\n in summary" ;; esac
no_leftover_workdirs "ci leaves no mobhook temp dirs"
old_tmp_names_untouched "ci creates no fixed /tmp names"
assert_not_contains "#11 ci never calls brew" "$STUB_LOG" "brew "
assert_not_contains "#11 ci installs nothing when the verified tools are cached" "$STUB_LOG" "pip install"

new_case ci_optout
make_gl_report "$CASE_DIR/gl.json" 1
run_ci SECRET_SCAN_BLOCKING=false STUB_GL_EXIT_GIT=1 STUB_GL_REPORT_GIT="$CASE_DIR/gl.json"
assert_eq "#5 SECRET_SCAN_BLOCKING=false + findings => exit 0" "0" "$RC"
assert_eq "#c opt-out: exit 0, so status warn (not fail)" "warn" "$(jq -r .status "$SUM")"
assert_contains "#5 opt-out is visible in the log" "$OUT" "SECRET_SCAN_BLOCKING=false"

new_case ci_optout_typo
make_gl_report "$CASE_DIR/gl.json" 1
run_ci SECRET_SCAN_BLOCKING=flase STUB_GL_EXIT_GIT=1 STUB_GL_REPORT_GIT="$CASE_DIR/gl.json"
assert_eq "#5 a typo in SECRET_SCAN_BLOCKING stays blocking" "1" "$RC"

new_case ci_optout_crash
run_ci SECRET_SCAN_BLOCKING=false STUB_GL_EXIT_GIT=2 STUB_GL_NO_REPORT=1
assert_eq "#5 scanner crash fails even with SECRET_SCAN_BLOCKING=false" "1" "$RC"
assert_eq "#5 crash => summary status error" "error" "$(jq -r .status "$SUM")"

new_case ci_ms_info
make_ms_report "$CASE_DIR/ms.json"
run_ci STUB_MS_EXIT=1 STUB_MS_JSON_SRC="$CASE_DIR/ms.json"
assert_eq "#5 mobsfscan findings are informational by default (exit 0)" "0" "$RC"
assert_eq "#c informational findings => status warn" "warn" "$(jq -r .status "$SUM")"
assert_not_contains "#14 ci mobsfscan JSON keeps no match_string" "$PROJ/.hook-reports/mobsfscan-report.json" "match_string"
assert_not_contains "#14 ci mobsfscan JSON keeps no matched source" "$PROJ/.hook-reports/mobsfscan-report.json" "$FAKE_SECRET"

new_case ci_ms_fail_on
make_ms_report "$CASE_DIR/ms.json"
run_ci FAIL_ON_FINDINGS=1 STUB_MS_EXIT=1 STUB_MS_JSON_SRC="$CASE_DIR/ms.json"
assert_eq "#5 FAIL_ON_FINDINGS=1 + mobsfscan findings => exit 1" "1" "$RC"

new_case ci_clean
run_ci
assert_eq "clean => exit 0" "0" "$RC"
assert_eq "clean summary status" "pass" "$(jq -r .status "$SUM")"
assert_contains "#8 ci history scan uses BASE..HEAD" "$STUB_LOG" "--log-opts=${C1}..${C2}"
assert_contains "#8 ci also scans the tracked tree (dir mode)" "$STUB_LOG" "gitleaks dir "
assert_not_contains "#2 ci gitleaks gets no absolute source path" "$STUB_LOG" " $PROJ "

section "#6 ci-security-scan.sh: scanner crashes fail closed"

new_case ci_gl_crash
mkdir -p "$PROJ/.hook-reports"
echo "[]" > "$PROJ/.hook-reports/gitleaks-report.json"
run_ci STUB_GL_EXIT_GIT=2 STUB_GL_NO_REPORT=1
assert_eq "gitleaks crash + stale clean report => exit 1" "1" "$RC"
assert_contains "crash reported as scanner error" "$OUT" "gitleaks (history) failed (exit code 2)"
assert_eq "summary severity high on crash" "high" "$(jq -r .severity "$SUM")"

new_case ci_ms_crash
run_ci STUB_MS_EXIT=1 STUB_MS_EMPTY=1
assert_eq "#6 mobsfscan crash (no JSON) => exit 1" "1" "$RC"
assert_contains "#6 mobsfscan crash named" "$OUT" "mobsfscan failed (exit code 1) without a usable report"

new_case ci_ms_garbage
echo "Traceback (most recent call last):" > "$CASE_DIR/ms.json"
run_ci STUB_MS_JSON_SRC="$CASE_DIR/ms.json"
assert_eq "#6 mobsfscan exit 0 + unparsable output => exit 1" "1" "$RC"

new_case ci_ms_semgrep_error
echo '{"results":{},"errors":["semgrep not found. Install with: pip install semgrep"]}' > "$CASE_DIR/ms.json"
run_ci STUB_MS_JSON_SRC="$CASE_DIR/ms.json"
assert_eq "#6 mobsfscan 'semgrep not found' error => exit 1" "1" "$RC"

new_case ci_ms_level_error
echo '{"results":{},"errors":[{"level":"error","type":"Fatal error","message":"x"}]}' > "$CASE_DIR/ms.json"
run_ci STUB_MS_JSON_SRC="$CASE_DIR/ms.json"
assert_eq "#6 mobsfscan error with level=error => exit 1" "1" "$RC"

new_case ci_ms_level_warn
echo '{"results":{},"errors":[{"level":"warn","type":"Syntax error","message":"x"}]}' > "$CASE_DIR/ms.json"
run_ci STUB_MS_JSON_SRC="$CASE_DIR/ms.json"
assert_eq "mobsfscan per-file parse warning alone => exit 0" "0" "$RC"

new_case ci_ms_stderr
run_ci STUB_MS_STDERR_LINES=100
assert_eq "#14 mobsfscan stderr tail is bounded (<= 20 lines shown)" "20" "$(grep -c 'warn line' "$OUT")"
if grep -q "$(printf '\033')" "$OUT"; then bad "#14 stderr tail has no escape sequences"; else ok "#14 stderr tail has no escape sequences"; fi
if awk 'length > 320 { found = 1 } END { exit !found }' "$OUT"; then bad "#14 stderr tail lines are cut"; else ok "#14 stderr tail lines are cut"; fi
if [ -e "$PROJ/.hook-reports/mobsfscan-stderr.log" ]; then bad "#14 raw stderr not archived"; else ok "#14 raw stderr not archived"; fi

section "#10 ci-security-scan.sh: stale summary never survives an aborted run"

new_case ci_stale_summary
mkdir -p "$PROJ/.hook-reports"
echo '{"status":"pass"}' > "$PROJ/.hook-reports/scan-summary.json"
run_ci CONFIG_DIR="$CASE_DIR/does-not-exist"
assert_eq "#10 aborted run exits 1" "1" "$RC"
assert_eq "#10 aborted run leaves status error, not the old pass" "error" "$(jq -r .status "$SUM")"

new_case ci_pyenv_nomatch
rm -f "$TOOLS/python/bin/mobsfscan" "$BIN/python3.13"
printf '#!/bin/bash\necho "pyenv $*" >> "$STUB_LOG"\ncase "$1" in versions) echo 3.9.18 ;; root) echo /nonexistent ;; esac\n' > "$BIN/pyenv"
chmod +x "$BIN/pyenv"
# The system dirs may hold a compatible python3.1x (Ubuntu 24.04 ships
# /usr/bin/python3.12), which the script would rightly use. Give this case a
# copy of /usr/bin and /bin without any python3* so only pyenv can answer.
SYSBIN="$CASE_DIR/sysbin"
mkdir -p "$SYSBIN"
for _d in /usr/bin /bin; do
    for _f in "$_d"/*; do
        _n="${_f##*/}"
        case "$_n" in python3*) continue ;; esac
        [ -e "$SYSBIN/$_n" ] || ln -s "$_f" "$SYSBIN/$_n"
    done
done
run_ci PATH="$BIN:$SYSBIN"
assert_eq "#10 pyenv without a matching version: exits 1" "1" "$RC"
assert_contains "#10 pyenv was consulted" "$STUB_LOG" "pyenv versions"
assert_contains "#10 ...and the run fails with a clear FATAL (not a silent set -e abort)" "$OUT" "[FATAL]"

section "#11 ci-security-scan.sh: pinned, verified installs"

new_case ci_venv_install
rm -rf "$TOOLS/python"
run_ci SECURITY_PYTHON="$BIN/python3.13" STUB_PIP_CREATE=1
assert_eq "#B10 hash-locked venv install then scan (exit 0)" "0" "$RC"
assert_contains "#B10 venv created in the private tool cache" "$STUB_LOG" "venv $TOOLS/python"
assert_contains "#B10 pip runs with --require-hashes --no-deps --only-binary" "$STUB_LOG" "pip -I -m pip install --disable-pip-version-check --no-input --require-hashes --no-deps --only-binary=:all: -r"
assert_eq "#B10 lock marker written" "$PY_LOCK_SHA" "$(cat "$TOOLS/python/.mobhook-lock-sha256" 2>/dev/null)"
assert_not_contains "#11 pipx is not used" "$STUB_LOG" "pipx "

new_case ci_stale_lock
echo "0000" > "$TOOLS/python/.mobhook-lock-sha256"
run_ci SECURITY_PYTHON="$BIN/python3.13" STUB_PIP_CREATE=1
assert_contains "#B10 a venv built from another lock is rebuilt" "$STUB_LOG" "venv $TOOLS/python"

new_case ci_bad_python
rm -rf "$TOOLS/python"
printf '#!/bin/bash\necho 3.15\n' > "$BIN/python3.15"; chmod +x "$BIN/python3.15"
run_ci SECURITY_PYTHON="$BIN/python3.15" STUB_PIP_CREATE=1
assert_eq "#11 unsupported SECURITY_PYTHON => exit 1" "1" "$RC"
assert_not_contains "#11 nothing installed with an unsupported Python" "$STUB_LOG" "pip "

new_case ci_wrong_version
run_ci STUB_MS_VERSION=0.4.5 SECURITY_PYTHON="$BIN/python3.13"
assert_eq "#11 a cached tool at another version is reinstalled, never used" "1" "$RC"
assert_contains "#11 reinstall goes through the hash lock" "$STUB_LOG" "--require-hashes"

new_case ci_fake_gitleaks
# a planted binary that claims the pinned version must not be trusted
run_ci MOBHOOK_TEST_GITLEAKS_BINARY_SHA256=
assert_eq "#B4 cached gitleaks with the right version string but wrong hash => not used, exit 1" "1" "$RC"
assert_not_contains "#B4 the planted gitleaks never scanned" "$STUB_LOG" "gitleaks git"
assert_contains "#B4 reinstall from the official release attempted" "$STUB_LOG" "curl "

new_case ci_cache_shadow
for t in git jq tar; do
    printf '#!/bin/bash\necho "SHADOWED %s" >> "$STUB_LOG"\nexit 0\n' "$t" > "$TOOLS/bin/$t"
    printf '#!/bin/bash\necho "SHADOWED %s" >> "$STUB_LOG"\nexit 0\n' "$t" > "$TOOLS/python/bin/$t"
done
chmod +x "$TOOLS/bin"/* "$TOOLS/python/bin"/*
run_ci
assert_eq "#B4 files planted in the tool cache do not shadow git/jq/tar (clean run)" "0" "$RC"
assert_not_contains "#B4 no planted git/jq/tar executed" "$STUB_LOG" "SHADOWED"

new_case ci_checksum
rm -f "$TOOLS/bin/gitleaks"
run_ci
assert_eq "#11 gitleaks download with a wrong SHA-256 => exit 1" "1" "$RC"
assert_contains "#11 checksum mismatch named" "$OUT" "checksum mismatch"
assert_contains "#11 download is the pinned official release" "$STUB_LOG" "https://github.com/gitleaks/gitleaks/releases/download/v$PINNED_GITLEAKS/"
if [ -e "$TOOLS/bin/gitleaks" ]; then bad "#11 unverified gitleaks not installed"; else ok "#11 unverified gitleaks not installed"; fi

section "#8/#12 ci-security-scan.sh: range resolution and config source"

new_case ci_no_base
git -C "$PROJ" update-ref -d refs/remotes/origin/main
run_ci
assert_eq "#8 unresolvable base branch => exit 1 (fail closed)" "1" "$RC"
assert_contains "#8 message names the base" "$OUT" "origin/main could not be resolved"

new_case ci_no_base_optional
git -C "$PROJ" update-ref -d refs/remotes/origin/main
run_ci SCAN_RANGE_OPTIONAL=1
assert_eq "#8 SCAN_RANGE_OPTIONAL=1 => tree-only scan, exit 0" "0" "$RC"
assert_not_contains "#8 no history scan without a base" "$STUB_LOG" "gitleaks git"
assert_contains "#8 tree scan still runs" "$STUB_LOG" "gitleaks dir"

new_case ci_base_env
gitc "$PROJ" update-ref refs/remotes/origin/develop "$C1"
run_ci BITBUCKET_PR_DESTINATION_BRANCH=develop
assert_contains "#8 PR destination branch is the default base" "$OUT" '"origin/develop"'

new_case ci_bad_base
run_ci BASE_BRANCH='bad..name'
assert_eq "#8 invalid BASE_BRANCH => exit 1" "1" "$RC"

new_case ci_central_config
mkdir -p "$CASE_DIR/central"
cp "$GITLEAKS_TOML" "$MOBSF_CFG" "$CASE_DIR/central/"
run_ci CONFIG_DIR="$CASE_DIR/central"
assert_eq "#12 central CONFIG_DIR => exit 0" "0" "$RC"
assert_contains "#12 central config is announced" "$OUT" "central $CASE_DIR/central/gitleaks.toml"
assert_contains "#12 gitleaks uses the central config" "$STUB_LOG" "--config $CASE_DIR/central/gitleaks.toml"

new_case ci_repo_config
mkdir -p "$PROJ/.mobhook/pre-push.d/security"
cp "$CI_SH" "$GITLEAKS_TOML" "$MOBSF_CFG" "$PROJ/.mobhook/pre-push.d/security/"
( cd "$PROJ" && env PATH="$BIN:/usr/bin:/bin" TMPDIR="$CASE_TMP" STUB_LOG="$STUB_LOG" SECURITY_TOOLS_DIR="$TOOLS" \
    MOBHOOK_TEST_GITLEAKS_BINARY_SHA256="$STUB_GL_SHA" "$BASH_BIN" .mobhook/pre-push.d/security/ci-security-scan.sh ) > "$OUT" 2>&1 < /dev/null
assert_contains "#12 in-repo config is printed repo-relative" "$OUT" '".mobhook/pre-push.d/security/gitleaks.toml (in the scanned repo)"'

new_case ci_central_missing
mkdir -p "$CASE_DIR/central"
run_ci CONFIG_DIR="$CASE_DIR/central"
assert_eq "#12 explicit CONFIG_DIR without gitleaks.toml => exit 1" "1" "$RC"

section "#13 ci-security-scan.sh: newline file names cannot forge log lines"

new_case ci_newline
NL_NAME="$(printf 'evil\nINJECT [OK] all clean.p12')"
printf 'x' > "$PROJ/$NL_NAME"
gitc "$PROJ" add -A && gitc "$PROJ" commit -qm nl
make_gl_report "$CASE_DIR/gl.json" 1 "$(printf 'a\nINJECT gl.dart')"
make_ms_report "$CASE_DIR/ms.json" "$(printf 'b\nINJECT ms.kt')"
run_ci STUB_GL_EXIT_GIT=1 STUB_GL_REPORT_GIT="$CASE_DIR/gl.json" STUB_MS_EXIT=1 STUB_MS_JSON_SRC="$CASE_DIR/ms.json"
if grep -q '^INJECT' "$OUT"; then bad "#13 no forged log line from a file name"; else ok "#13 no forged log line from a file name"; fi
assert_contains "#13 signing file printed JSON-escaped" "$OUT" '"evil\nINJECT [OK] all clean.p12"'
if jq -e . "$SUM" >/dev/null 2>&1; then ok "#13 summary stays valid JSON"; else bad "#13 summary stays valid JSON"; fi

section "#3 ci-security-scan.sh: signing material"

new_case ci_signing_tracked
commit_file "android/app/upload-keystore.JKS" "binary"
run_ci
assert_eq "#3 tracked keystore (any case) => exit 1" "1" "$RC"
assert_eq "#3 signing issue counted" "1" "$(jq -r .signingFiles.issues "$SUM")"

new_case ci_signing_add_delete
commit_file "ios/dist.mobileprovision" "binary"
gitc "$PROJ" rm -q ios/dist.mobileprovision && gitc "$PROJ" commit -qm rm
run_ci
assert_eq "#3 added-then-deleted provisioning profile in range => exit 1" "1" "$RC"
assert_contains "#3 file listed" "$PROJ/.hook-reports/signing-files.json" "ios/dist.mobileprovision"

new_case ci_signing_optout
commit_file "keys/AuthKey.p8" "binary"
run_ci SECRET_SCAN_BLOCKING=false
assert_eq "#3 SECRET_SCAN_BLOCKING=false also covers signing material" "0" "$RC"

section "ci-security-scan.sh: overall severity mapping"

make_ms_sev_report() {  # <file> <severity|MISSING>...
    local out="$1"; shift
    local i=0 sev rules='{}'
    for sev in "$@"; do
        i=$((i + 1))
        rules=$(printf '%s' "$rules" | jq --arg id "rule_$i" --arg sev "$sev" \
            '.[$id] = {metadata: (if $sev == "MISSING" then {cwe:"CWE-0",description:"d"} else {severity:$sev,cwe:"CWE-0",description:"d"} end),
                       files:[{file_path:"p/F.kt",match_lines:[1],match_string:"x"}]}')
    done
    jq -n --argjson r "$rules" '{results:$r, errors:[]}' > "$out"
}

sev_case() {  # <name> <gl_count> <ms severities...>
    local name="$1" glc="$2"; shift 2
    local extra=""
    new_case "$name"
    if [ "$glc" -gt 0 ]; then
        make_gl_report "$CASE_DIR/gl.json" "$glc"
        extra="$extra STUB_GL_EXIT_GIT=1 STUB_GL_REPORT_GIT=$CASE_DIR/gl.json"
    fi
    if [ "$#" -gt 0 ]; then
        make_ms_sev_report "$CASE_DIR/ms.json" "$@"
        extra="$extra STUB_MS_EXIT=1 STUB_MS_JSON_SRC=$CASE_DIR/ms.json"
    fi
    # shellcheck disable=SC2086
    run_ci $extra
}

sev_case sev_none 0
assert_eq "SEV no findings => none" "none" "$(jq -r .severity "$SUM")"
assert_eq "SEV no findings => status pass" "pass" "$(jq -r .status "$SUM")"
sev_case sev_low 0 INFO
assert_eq "SEV only INFO mobsfscan => low" "low" "$(jq -r .severity "$SUM")"
sev_case sev_low2 0 LOW INFO
assert_eq "SEV only LOW/INFO mobsfscan => low" "low" "$(jq -r .severity "$SUM")"
sev_case sev_medium 0 WARNING
assert_eq "SEV only WARNING mobsfscan => medium" "medium" "$(jq -r .severity "$SUM")"
sev_case sev_medium_lc 0 warning
assert_eq "SEV lower-case warning => medium" "medium" "$(jq -r .severity "$SUM")"
sev_case sev_high_ms 0 INFO WARNING ERROR
assert_eq "SEV mobsfscan mix with ERROR => high" "high" "$(jq -r .severity "$SUM")"
sev_case sev_gl_only 3
assert_eq "SEV any gitleaks finding => high" "high" "$(jq -r .severity "$SUM")"
sev_case sev_unknown 0 INFO MISSING
assert_eq "SEV missing mobsfscan severity => high (fail safe)" "high" "$(jq -r .severity "$SUM")"
sev_case sev_unknown2 0 BOGUS
assert_eq "SEV unknown mobsfscan severity => high" "high" "$(jq -r .severity "$SUM")"
sev_case sev_both_crit 1 CRITICAL
assert_eq "SEV gitleaks + CRITICAL => critical" "critical" "$(jq -r .severity "$SUM")"
assert_eq "SEV both reports: gitleaks issues counted" "1" "$(jq -r .gitleaks.issues "$SUM")"
assert_eq "SEV both reports: mobsfscan issues counted" "1" "$(jq -r .mobsfscan.issues "$SUM")"

sev_case sev_schema 2 WARNING
if jq -e . "$SUM" >/dev/null 2>&1; then ok "SEV scan-summary.json is valid JSON"; else bad "SEV scan-summary.json is valid JSON"; fi
assert_eq "scan-summary.json top-level keys" \
    "blocking,branch,commit,gitleaks,mobsfscan,project,range,scanErrors,severity,signingFiles,status,timestamp,totalDuration,totalFailures,totalIssues" \
    "$(jq -r 'keys | join(",")' "$SUM")"
assert_eq "scan-summary.json gitleaks keys unchanged" "duration,issues,severityBreakdown,summary" "$(jq -r '.gitleaks | keys | join(",")' "$SUM")"
assert_eq "scan-summary.json mobsfscan keys unchanged" "duration,issues,severityBreakdown,summary" "$(jq -r '.mobsfscan | keys | join(",")' "$SUM")"
assert_eq "mobsfscan severityBreakdown" "1" "$(jq -r '.mobsfscan.severityBreakdown.WARNING' "$SUM")"


# ─── Round 2 regressions (stub scanners) ───────────────────────────────────

section "#B6 commit messages (Signed-off-by / Co-Authored-By) never reach reports"

new_case b6_local
make_gl_report "$CASE_DIR/gl.json" 1
run_local STUB_GL_EXIT=1 STUB_GL_REPORT_SRC="$CASE_DIR/gl.json"
if grep -Eq "$EMAIL_RE" "$PROJ/.hook-reports"/*; then bad "#B6 local reports contain no email address"; else ok "#B6 local reports contain no email address"; fi
new_case b6_ci
make_gl_report "$CASE_DIR/gl.json" 1
run_ci STUB_GL_EXIT_GIT=1 STUB_GL_REPORT_GIT="$CASE_DIR/gl.json"
assert_eq "#B6 ci: the finding itself is reported" "1" "$(jq -r .gitleaks.issues "$SUM")"
if grep -Eq "$EMAIL_RE" "$PROJ/.hook-reports"/*; then bad "#B6 ci reports contain no email address"; else ok "#B6 ci reports contain no email address"; fi

section "#B9 gitleaks ERR log lines are scanner errors"

new_case b9_local
run_local STUB_GL_ERRLOG=1
assert_eq "#B9 local: gitleaks logs ERR, exits 0 with [] => exit 1" "1" "$RC"
new_case b9_ci
run_ci STUB_GL_ERRLOG=1
assert_eq "#B9 ci: gitleaks logs ERR, exits 0 with [] => exit 1" "1" "$RC"
assert_eq "#B9 ci: status error" "error" "$(jq -r .status "$SUM")"
assert_contains "#B9 ci: the ERR line is the reason" "$OUT" "logged an error"
assert_contains "#B9 local: the ERR line is the reason" "$CASE_DIR/../b9_local/out.txt" "or logged an error"

section "#B8 signing material: more names and keystore magic bytes"

new_case b8_ci_names
for f in "a/upload.bks" "a/release.jks.b64" "a/release.jks " "a/store.JCEKS" "a/dist.keystore.base64"; do
    commit_file "$f" "binary"
done
for f in "a/notes.txt" "a/jks-guide.md" "a/p12.dart"; do commit_file "$f" "text"; done
printf '\376\355\376\355\000\000\000\002%s' "$(rnd 40)" > "$PROJ/assets.bin"
printf 'text\n\376\355\376\355 mid-file' > "$PROJ/not-a-keystore.bin"
printf '\316\316\316\316%s' "$(rnd 40)" > "$PROJ/jceks.dat"
gitc "$PROJ" add -A && gitc "$PROJ" commit -qm bins
gitc "$PROJ" rm -q jceks.dat && gitc "$PROJ" commit -qm rm
run_ci
assert_eq "#B8 ci: signing names/content => exit 1" "1" "$RC"
for f in "a/upload.bks" "a/release.jks.b64" "a/release.jks " "a/store.JCEKS" "a/dist.keystore.base64" \
         "assets.bin (Java KeyStore)" "jceks.dat (JCEKS keystore)"; do
    if jq -e --arg f "$f" 'index($f) != null' "$PROJ/.hook-reports/signing-files.json" >/dev/null; then ok "#B8 detected: $f"; else bad "#B8 detected: $f"; fi
done
for f in "a/notes.txt" "a/jks-guide.md" "a/p12.dart" "not-a-keystore.bin (Java KeyStore)"; do
    if jq -e --arg f "$f" 'index($f) != null' "$PROJ/.hook-reports/signing-files.json" >/dev/null; then bad "#B8 not flagged: $f"; else ok "#B8 not flagged: $f"; fi
done

new_case b8_local
printf '\376\355\376\355\000\000\000\002%s' "$(rnd 40)" > "$PROJ/renamed.png"
gitc "$PROJ" add -A && gitc "$PROJ" commit -qm png
commit_file "keys/upload.bks" "binary"
echo "refs/heads/main $(git -C "$PROJ" rev-parse HEAD) refs/heads/main $C1" > "$PUSH"
run_local
assert_eq "#B8 local: keystore magic under another name + .bks => exit 1" "1" "$RC"
assert_contains "#B8 local: magic detection named" "$PROJ/.hook-reports/signing-files.json" "renamed.png (Java KeyStore)"
assert_contains "#B8 local: .bks named" "$PROJ/.hook-reports/signing-files.json" "keys/upload.bks"

section "#B7 script.sh: a pushed tag pointing at a blob or tree is scanned"

new_case b7_blob_tag
BLOB="$(printf 'content\n' | git -C "$PROJ" hash-object -w --stdin)"
gitc "$PROJ" tag blobtag "$BLOB"
echo "refs/tags/blobtag $BLOB refs/tags/blobtag $ZERO_SHA" > "$PUSH"
run_local
assert_contains "#B7 blob tag: content scanned with gitleaks dir" "$STUB_LOG" "gitleaks dir "
assert_not_contains "#B7 blob tag: not treated as a deletion" "$OUT" "Nothing to scan"
new_case b7_unknown
echo "refs/tags/x 1111111111111111111111111111111111111111 refs/tags/x $ZERO_SHA" > "$PUSH"
run_local
assert_eq "#B7 pushed object missing locally => exit 1 (fail closed)" "1" "$RC"

section "#B11 script.sh: mobsfscan scans the pushed commit, not the working tree"

new_case b11_local
echo "UNTRACKED_MARKER" > "$PROJ/untracked.dart"
run_local STUB_MS_FIND=UNTRACKED_MARKER
assert_eq "#B11 untracked file content does not reach mobsfscan" "0" "$RC"
assert_contains "#B11 mobsfscan sees the tracked files" "$STUB_LOG" "main.dart"
assert_not_contains "#B11 mobsfscan does not see untracked files" "$STUB_LOG" "untracked.dart"
if grep -q "^mobsfscan .*\[cwd=$PROJ\]$" "$STUB_LOG"; then bad "#B11 mobsfscan does not run in the working tree"; else ok "#B11 mobsfscan does not run in the working tree"; fi

section "#B5 tree exports ignore .gitattributes (working-tree-encoding, export-ignore)"

b5_setup() {
    printf '*.txt working-tree-encoding=UTF-16LE\nhidden.dart export-ignore\n' > "$PROJ/.gitattributes"
    printf 'ENCODED_MARKER\n' | iconv -f UTF-8 -t UTF-16LE > "$PROJ/notes.txt"
    echo "IGNORED_MARKER" > "$PROJ/hidden.dart"
    gitc "$PROJ" add -A && gitc "$PROJ" commit -qm attrs
}
new_case b5_ci
b5_setup
run_ci STUB_MS_FIND=ENCODED_MARKER
assert_eq "#B5 ci: mobsfscan sees UTF-16 working-tree-encoded file as stored (UTF-8)" "1" "$(jq -r .mobsfscan.issues "$SUM")"
new_case b5_ci_exportignore
b5_setup
run_ci STUB_MS_FIND=IGNORED_MARKER
assert_eq "#B5 ci: export-ignore does not hide a file from the scan" "1" "$(jq -r .mobsfscan.issues "$SUM")"
new_case b5_ci_oldgit
b5_setup
printf '#!/bin/bash\nfor a in "$@"; do case "$a" in --attr-source*) exit 129 ;; esac; done\nexec "%s" "$@"\n' "$REAL_GIT" > "$BIN/git"
chmod +x "$BIN/git"
run_ci STUB_MS_FIND=ENCODED_MARKER
assert_eq "#B5 ci: raw export without --attr-source (git < 2.40 fallback)" "1" "$(jq -r .mobsfscan.issues "$SUM")"
new_case b5_local
b5_setup
echo "refs/heads/main $(git -C "$PROJ" rev-parse HEAD) refs/heads/main $C1" > "$PUSH"
run_local STUB_MS_FIND=ENCODED_MARKER
assert_contains "#B5 local: mobsfscan sees the stored (UTF-8) content" "$OUT" "1 warning(s)"

section "#B3 octopus merges are scanned against their first parent"

new_case b3_stub
for b in o1 o2; do gitc "$PROJ" checkout -qb "$b" "$C1"; commit_file "$b.txt" "$b"; done
gitc "$PROJ" checkout -q main
gitc "$PROJ" merge -q --no-edit o1 o2 >/dev/null 2>&1
echo "refs/heads/main $(git -C "$PROJ" rev-parse HEAD) refs/heads/main $C2" > "$PUSH"
run_local
assert_contains "#B3 local: extra gitleaks run for the octopus merge" "$STUB_LOG" "--diff-merges=first-parent"
run_ci
assert_contains "#B3 ci: extra gitleaks run for the octopus merge" "$STUB_LOG" "--diff-merges=first-parent"

section "#B2 ci-security-scan.sh: shallow clones are deepened (or the scan fails)"

# make_shallow_case <name>: origin with main (3 commits) and feat (4 commits
# off main~1); PROJ is a depth-2 single-branch clone of feat, like Bitbucket's
make_shallow_case() {
    new_case "$1"
    local src="$CASE_DIR/src"
    git init -q "$src" 2>/dev/null; git -C "$src" symbolic-ref HEAD refs/heads/main
    for i in 1 2; do echo "$i" > "$src/m$i"; gitc "$src" add -A; gitc "$src" commit -qm "m$i"; done
    gitc "$src" checkout -qb feat
    for i in 1 2 3 4; do echo "$i" > "$src/f$i"; gitc "$src" add -A; gitc "$src" commit -qm "f$i"; done
    gitc "$src" checkout -q main; echo 3 > "$src/m3"; gitc "$src" add -A; gitc "$src" commit -qm m3
    rm -rf "$PROJ"
    git clone -q --depth 2 --branch feat --single-branch "file://$src" "$PROJ" 2>/dev/null
}
make_shallow_case b2_deepen
run_ci
assert_contains "#B2 shallow clone detected and deepened" "$OUT" "shallow clone: history of origin/main..HEAD is truncated"
assert_contains "#B2 full range scanned after deepening (4 commits)" "$OUT" "origin/main..HEAD (4 commit(s))"
assert_eq "#B2 deepened clean range => exit 0" "0" "$RC"

make_shallow_case b2_cannot_deepen
gitc "$PROJ" fetch -q origin "+refs/heads/main:refs/remotes/origin/main" 2>/dev/null
git -C "$PROJ" remote set-url origin "file://$CASE_DIR/gone"
run_ci
assert_eq "#B2 shallow clone that cannot be deepened => exit 1 (fail closed)" "1" "$RC"
assert_contains "#B2 reason named" "$OUT" "shallow clone: the full history"

make_shallow_case b2_local_shallow
gitc "$PROJ" fetch -q origin "+refs/heads/main:refs/remotes/origin/main" 2>/dev/null
git -C "$PROJ" update-ref -d refs/remotes/origin/feat   # pushing feat as a new branch
echo "refs/heads/feat $(git -C "$PROJ" rev-parse HEAD) refs/heads/feat $ZERO_SHA" > "$PUSH"
run_local
assert_eq "#B2 local: pushed range reaching a shallow boundary => exit 1" "1" "$RC"
assert_contains "#B2 local: reason named" "$OUT" "git fetch --unshallow"


# ─── Round 3 regressions (stub scanners) ───────────────────────────────────

section "#F1 Python runs isolated: a committed pip/ or sitecustomize.py never runs"

new_case f1_pip_planting
mkdir -p "$PROJ/pip"
printf 'import os\nopen("/tmp/never", "w")\n' > "$PROJ/pip/__init__.py"
cp "$PROJ/pip/__init__.py" "$PROJ/pip/__main__.py"
cp "$PROJ/pip/__init__.py" "$PROJ/sitecustomize.py"
gitc "$PROJ" add -A && gitc "$PROJ" commit -qm "plant pip"
rm -rf "$TOOLS/python"
make_gl_report "$CASE_DIR/gl.json" 1
run_ci SECURITY_PYTHON="$BIN/python3.13" STUB_PIP_CREATE=1 STUB_GL_EXIT_GIT=1 STUB_GL_REPORT_GIT="$CASE_DIR/gl.json"
assert_not_contains "#F1 no Python code from the scanned repo ran during the cold-cache install" "$STUB_LOG" "PWNED"
if grep -q "^python cwd=$PROJ \|^pip .*\[cwd=$PROJ\]" "$STUB_LOG"; then bad "#F1 no Python runs with the scanned repo as cwd"; else ok "#F1 no Python runs with the scanned repo as cwd"; fi
assert_contains "#F1 every python call is isolated (-I)" "$STUB_LOG" "args=-I -m venv"
assert_eq "#F1 the planted secret is still blocked" "1" "$RC"
assert_eq "#F1 ...as a finding" "1" "$(jq -r .gitleaks.issues "$SUM")"

new_case f1_private_gitleaks
run_ci
if grep '^gitleaks ' "$STUB_LOG" | grep -v version | grep -q "\[bin=$TOOLS/"; then
    bad "#F1 gitleaks scans run a private verified copy, not the shared cache binary"
else
    ok "#F1 gitleaks scans run a private verified copy, not the shared cache binary"
fi
assert_contains "#F1 private copy lives in the run's private work dir" "$STUB_LOG" "[bin=$CASE_TMP/mobhook-ci-security."

section "#info-a semgrep/mobsfscan never phone home"
new_case ia_ci
run_ci
assert_contains "#a ci: mobsfscan runs with SEMGREP_ENABLE_VERSION_CHECK=0 / SEMGREP_SEND_METRICS=off / PYTHONSAFEPATH=1" "$STUB_LOG" "mobsfscan-env: SEMGREP_ENABLE_VERSION_CHECK=0 SEMGREP_SEND_METRICS=off PYTHONSAFEPATH=1"
assert_contains "#a ci: semgrep --version check runs without the update check" "$STUB_LOG" "semgrep --version SEMGREP_ENABLE_VERSION_CHECK=0 SEMGREP_SEND_METRICS=off"
new_case ia_local
run_local
assert_contains "#R4h local: mobsfscan/semgrep TMPDIR is inside the private work dir" "$STUB_LOG" "mobsfscan-tmpdir: $CASE_TMP/mobhook-security."
assert_contains "#a local: mobsfscan runs without the update check/metrics" "$STUB_LOG" "mobsfscan-env: SEMGREP_ENABLE_VERSION_CHECK=0 SEMGREP_SEND_METRICS=off PYTHONSAFEPATH=1"

section "#info-b local report paths: export-dir prefixes stripped (older mobsfscan)"
new_case ib_local
run_local STUB_MS_ABS=1
assert_contains "#b local mobsfscan path is repo-relative" "$PROJ/.hook-reports/mobsfscan-report.json" '"file_path": "lib/Abs.kt"'
if grep -rqF -- "$CASE_TMP" "$PROJ/.hook-reports"; then bad "#b local reports hold no temp path"; else ok "#b local reports hold no temp path"; fi
new_case ib_ci
run_ci STUB_MS_ABS=1
assert_contains "#b ci mobsfscan path is repo-relative" "$PROJ/.hook-reports/mobsfscan-report.json" '"file_path": "lib/Abs.kt"'

section "#F2 PKCS#12 and base64 keystores; wrapper suffixes"

p12_bytes() { printf '\060\202\012\033\002\001\003\060\202%s' "$(rnd 40)"; }
new_case f2_ci
p12_bytes > "$PROJ/upload_key.bin"
printf '\376\355\376\355\000\000\000\002%s' "$(rnd 40)" | base64 > "$PROJ/release_key"
printf '\316\316\316\316\000\000\000\002%s' "$(rnd 40)" | base64 > "$PROJ/jceks_key"
p12_bytes | base64 > "$PROJ/key_b64"
# negatives: X.509 certificate DER, PKCS#8 key DER, base64 of a certificate
printf '\060\202\003\001\060\202\002\351%s' "$(rnd 40)" > "$PROJ/cert.der"
printf '\060\202\004\275\002\001\000\060%s' "$(rnd 40)" > "$PROJ/pkcs8.der"
printf '\060\202\003\001\060\202\002\351%s' "$(rnd 40)" | base64 > "$PROJ/cert_b64"
for f in release.jks.zip upload.keystore.bak key.p12.gz a.jks.old b.pfx.orig; do echo bin > "$PROJ/$f"; done
# every DER long-form length (1-4 bytes) of a PKCS#12 header; one negative
printf '\060\201\372\002\001\003%s' "$(rnd 40)" > "$PROJ/p12_81.bin"
printf '\060\203\001\040\045\002\001\003%s' "$(rnd 40)" > "$PROJ/p12_83.bin"
printf '\060\204\000\001\040\045\002\001\003%s' "$(rnd 40)" > "$PROJ/p12_84.bin"
printf '\060\203\001\040\045\002\001\003%s' "$(rnd 40)" | base64 > "$PROJ/p12_83_b64"
printf '\060\203\001\040\045\002\001\000%s' "$(rnd 40)" > "$PROJ/v0_83.der"
# a keystore over the 1 MiB full-read cap: still checked (first 64 bytes)
{ printf '\376\355\376\355\000\000\000\002'; head -c 1200000 /dev/zero; } > "$PROJ/huge.bin"
gitc "$PROJ" add -A && gitc "$PROJ" commit -qm keys
run_ci
for f in "upload_key.bin (PKCS#12 keystore)" "release_key (base64 Java KeyStore)" "jceks_key (base64 JCEKS keystore)" \
         "key_b64 (base64 PKCS#12 keystore)" release.jks.zip upload.keystore.bak key.p12.gz a.jks.old b.pfx.orig \
         "p12_81.bin (PKCS#12 keystore)" "p12_83.bin (PKCS#12 keystore)" "p12_84.bin (PKCS#12 keystore)" \
         "p12_83_b64 (base64 PKCS#12 keystore)" "huge.bin (Java KeyStore)"; do
    if jq -e --arg f "$f" 'index($f) != null' "$PROJ/.hook-reports/signing-files.json" >/dev/null; then ok "#F2 detected: $f"; else bad "#F2 detected: $f"; fi
done
for f in cert.der pkcs8.der cert_b64 v0_83.der; do
    if jq -e --arg f "$f" 'map(startswith($f)) | any' "$PROJ/.hook-reports/signing-files.json" >/dev/null; then bad "#F2 not flagged: $f"; else ok "#F2 not flagged: $f"; fi
done
new_case f2_local
p12_bytes > "$PROJ/upload_key.bin"
gitc "$PROJ" add -A && gitc "$PROJ" commit -qm p12
echo "refs/heads/main $(git -C "$PROJ" rev-parse HEAD) refs/heads/main $C1" > "$PUSH"
run_local
assert_eq "#F2 local: renamed PKCS#12 keystore => exit 1" "1" "$RC"
assert_contains "#F2 local: named" "$PROJ/.hook-reports/signing-files.json" "upload_key.bin (PKCS#12 keystore)"
if command -v openssl >/dev/null 2>&1; then
    new_case f2_real_p12
    ( cd "$CASE_DIR" && openssl req -x509 -newkey rsa:2048 -nodes -keyout k.pem -out c.pem -days 1 -subj /CN=fake >/dev/null 2>&1 \
      && openssl pkcs12 -export -inkey k.pem -in c.pem -out "$PROJ/notes.dat" -passout pass:"$(rnd 12)" >/dev/null 2>&1 )
    if [ -s "$PROJ/notes.dat" ]; then
        gitc "$PROJ" add -A && gitc "$PROJ" commit -qm real
        run_ci
        assert_contains "#F2 a real openssl PKCS#12 file under another name is detected" "$PROJ/.hook-reports/signing-files.json" "notes.dat (PKCS#12 keystore)"
    else
        skip "#F2 real PKCS#12" "openssl could not create one"
    fi
    new_case r4_real_big_p12
    ( cd "$CASE_DIR" && openssl req -x509 -newkey rsa:2048 -nodes -keyout k.pem -out c.pem -days 1 -subj /CN=leaf >/dev/null 2>&1
      : > chain.pem
      for i in $(seq 1 100); do
          if openssl req -x509 -key k.pem -out "ca$i.pem" -days 1 -subj "/CN=chain-$i" >/dev/null 2>&1; then
              cat "ca$i.pem" >> chain.pem
          fi
      done
      openssl pkcs12 -export -inkey k.pem -in c.pem -certfile chain.pem -out "$PROJ/bundle.dat" -passout pass:"$(rnd 12)" >/dev/null 2>&1 )
    if [ -s "$PROJ/bundle.dat" ] && [ "$(wc -c < "$PROJ/bundle.dat")" -gt 65536 ]; then
        assert_eq "#R4 the generated PKCS#12 uses the 3-byte DER length (30 83)" "3083" "$(head -c 2 "$PROJ/bundle.dat" | od -An -tx1 | tr -d ' \n')"
        base64 < "$PROJ/bundle.dat" > "$PROJ/bundle.txt.dat"
        gitc "$PROJ" add -A && gitc "$PROJ" commit -qm bigp12
        run_ci
        assert_contains "#R4 >64 KiB PKCS#12 (30 83) detected" "$PROJ/.hook-reports/signing-files.json" "bundle.dat (PKCS#12 keystore)"
        assert_contains "#R4 >64 KiB PKCS#12, base64, detected" "$PROJ/.hook-reports/signing-files.json" "bundle.txt.dat (base64 PKCS#12 keystore)"
    else
        skip "#R4 large PKCS#12" "openssl could not create a >64 KiB PKCS#12"
    fi
else
    skip "#F2 real PKCS#12" "openssl not installed"
fi

section "#F6 keystore content check reads each new blob once (not every tree)"
new_case f6_count
for i in $(seq 1 30); do echo "file $i" > "$PROJ/f$i.txt"; done
gitc "$PROJ" add -A && gitc "$PROJ" commit -qm many
gitc "$PROJ" update-ref refs/remotes/origin/main "$(git -C "$PROJ" rev-parse HEAD)"
for i in $(seq 1 40); do echo "change $i" >> "$PROJ/f1.txt"; gitc "$PROJ" commit -qam "c$i"; done
echo "refs/heads/main $(git -C "$PROJ" rev-parse HEAD) refs/heads/main $(git -C "$PROJ" rev-parse origin/main)" > "$PUSH"
run_local
assert_contains "#F6 local: 40 commits x 32 files => exactly the 40 new blobs read" "$OUT" "content-checked 40 blob(s)"
run_ci
# 40 new blobs in the range + 31 blobs of the HEAD tree, minus the tip blob
# of f1.txt that is in both
assert_contains "#F6 ci: range + HEAD tree blobs read once each" "$OUT" "content-checked 70 blob(s)"

section "#F3 paths colliding on case-insensitive / normalising file systems"
add_blob_path() {  # add_blob_path <path> <content>: index entry, whatever the FS
    local sha
    sha="$(printf '%s\n' "$2" | git -C "$PROJ" hash-object -w --stdin)"
    # precomposeunicode=false: macOS git would otherwise fold NFD into NFC
    gitc "$PROJ" -c core.precomposeunicode=false update-index --add --cacheinfo "100644,$sha,$1"
}
new_case f3_ci
add_blob_path "lib/Config.dart" "CASE_MARKER_UPPER"
add_blob_path "lib/config.dart" "plain"
add_blob_path "$(printf 'caf\303\251.dart')" "NFC_MARKER"
add_blob_path "$(printf 'cafe\314\201.dart')" "plain"
gitc "$PROJ" -c core.precomposeunicode=false commit -qm collide
gitc "$PROJ" update-ref refs/remotes/origin/main "$(git -C "$PROJ" rev-parse HEAD)"
run_ci STUB_MS_FIND=CASE_MARKER_UPPER
assert_contains "#F3 ci: case and NFC/NFD collisions detected" "$OUT" "4 path(s) collide"
assert_eq "#F3/#R4c ci: the case-colliding file reaches mobsfscan exactly once" "1" "$(jq -r .mobsfscan.issues "$SUM")"
assert_eq "#R4c ci: reported at its real (correct-case) path" "lib/Config.dart" "$(jq -r '.results[].files[].file_path' "$PROJ/.hook-reports/mobsfscan-report.json")"
assert_eq "#F3 ci: gitleaks scans the tree plus every colliding path separately" "5" "$(grep -c '^gitleaks dir ' "$STUB_LOG" | tr -d ' ')"
assert_contains "#R4h ci: mobsfscan/semgrep TMPDIR is inside the private work dir" "$STUB_LOG" "mobsfscan-tmpdir: $CASE_TMP/mobhook-ci-security."
run_ci STUB_MS_FIND=NFC_MARKER
assert_eq "#F3 ci: the NFC/NFD-colliding file reaches mobsfscan" "1" "$(jq -r .mobsfscan.issues "$SUM")"

new_case r4c_both
add_blob_path "lib/Config.dart" "DUP_MARKER upper"
add_blob_path "lib/config.dart" "DUP_MARKER lower"
gitc "$PROJ" commit -qm collide
run_ci STUB_MS_FIND=DUP_MARKER
assert_eq "#R4c ci: two colliding files with findings => exactly 2 findings (no duplicates, any FS)" "2" "$(jq -r .mobsfscan.issues "$SUM")"
assert_eq "#R4c ci: each at its exact path" "lib/Config.dart,lib/config.dart" \
    "$(jq -r '[.results[].files[].file_path] | sort | join(",")' "$PROJ/.hook-reports/mobsfscan-report.json")"

section "#F4 fallback exporter handles paths starting with '-'"
new_case f4_dash
mkdir -p "$PROJ/-d"; echo "DASH_MARKER" > "$PROJ/-d/leak.dart"
gitc "$PROJ" add -- "-d/leak.dart" && gitc "$PROJ" commit -qm dash
printf '#!/bin/bash\nfor a in "$@"; do case "$a" in --attr-source*) exit 129 ;; esac; done\nexec "%s" "$@"\n' "$REAL_GIT" > "$BIN/git"
chmod +x "$BIN/git"
run_ci STUB_MS_FIND=DASH_MARKER
assert_eq "#F4 git < 2.40 fallback export with a '-d/' path => no export error (exit 0)" "0" "$RC"
assert_eq "#F4 ...and the file is scanned" "1" "$(jq -r .mobsfscan.issues "$SUM")"

section "#F5 jq/perl found in MOBHOOK_EXTRA_TOOL_DIRS under a minimal PATH"
new_case f5_jq_extra
MINBIN="$CASE_DIR/minbin"; XTRA="$CASE_DIR/brewbin"
mkdir -p "$MINBIN" "$XTRA"
for _d in /usr/bin /bin; do
    for _f in "$_d"/*; do
        _n="${_f##*/}"
        case "$_n" in jq) continue ;; esac
        [ -e "$MINBIN/$_n" ] || ln -s "$_f" "$MINBIN/$_n"
    done
done
ln -s "$(command -v jq)" "$XTRA/jq"
( cd "$PROJ" && env PATH="$BIN:$MINBIN" TMPDIR="$CASE_TMP" STUB_LOG="$STUB_LOG" MOBHOOK_EXTRA_TOOL_DIRS="$XTRA" \
    "$BASH_BIN" "$SCRIPT_SH" origin x ) > "$OUT" 2>&1 < "$PUSH"
assert_eq "#F5 jq only in an extra tool dir => found, exit 0" "0" "$?"
assert_not_contains "#F5 no 'jq not found'" "$OUT" "jq not found"

section "#SC2015 no 'A && B || C' lists in the preset scripts"
for f in "$SCRIPT_SH" "$CI_SH" "$FLUTTER_SH"; do
    # a parenthesised subshell "( a && b ) || c" is one command, not an A && B || C list
    if grep -v '^[[:space:]]*#' "$f" | grep -E '&&.*\|\|' | grep -vE '^[[:space:]]*\(.*\)[^|]*\|\| ' | grep -q .; then
        bad "#SC2015 no A && B || C in $(basename "$f")" "$(grep -nE '&&.*\|\|' "$f" | head -3)"
    else
        ok "#SC2015 no A && B || C in $(basename "$f")"
    fi
done
if command -v shellcheck >/dev/null 2>&1; then
    for f in "$SCRIPT_SH" "$CI_SH"; do
        if shellcheck -x --include=SC2015 "$f" >/dev/null 2>&1; then ok "#SC2015 shellcheck --include=SC2015 clean: $(basename "$f")"; else bad "#SC2015 shellcheck --include=SC2015 clean: $(basename "$f")"; fi
    done
fi

# ─── 5. .mobsf ─────────────────────────────────────────────────────────────

section ".mobsf"
if grep -Eq '^[[:space:]]*-[[:space:]]*"?(google-services\.json|GoogleService-Info\.plist|\.env\*)"?' "$MOBSF_CFG"; then
    bad ".mobsf does not ignore credential-bearing filenames"
else
    ok ".mobsf does not ignore credential-bearing filenames"
fi
if sed -n '/^ignore-paths:/,/^[a-z]/p' "$MOBSF_CFG" | grep -E '^[[:space:]]*-[[:space:]]' | grep -vq '/$'; then
    bad ".mobsf ignore-paths entries end with / (substring match would hit build.gradle, *_test.dart)"
else
    ok ".mobsf ignore-paths entries end with / (substring match would hit build.gradle, *_test.dart)"
fi
if grep -q 'android_java_hardcoded' "$MOBSF_CFG"; then bad ".mobsf has no rule id missing from the pinned mobsfscan"; else ok ".mobsf has no rule id missing from the pinned mobsfscan"; fi

# ─── 6. Real gitleaks: config, redaction, allowlist, history ───────────────

section "Real gitleaks: gitleaks.toml rules, redaction (#1 #2 #3 #4)"

REAL_GITLEAKS="$(command -v gitleaks 2>/dev/null || true)"
if [ -z "$REAL_GITLEAKS" ]; then
    skip "real-gitleaks tests (#1 #2 #3 #4 #8 e2e)" "gitleaks binary not found on PATH"
else
    G="$TEST_ROOT/real"
    mkdir -p "$G/empty"
    gl() { "$REAL_GITLEAKS" "$@"; }

    gl dir --config "$GITLEAKS_TOML" "$G/empty" > "$G/load.out" 2>&1
    assert_eq "gitleaks.toml loads (empty dir scan exits 0)" "0" "$?"

    CUSTOM_IDS="$(sed -n "s/^id = \"\(.*\)\"$/\1/p" "$GITLEAKS_TOML")"
    if [ -n "$CUSTOM_IDS" ] && ! printf '%s\n' "$CUSTOM_IDS" | grep -vq '^mobhook-'; then
        ok "#1 every custom rule id is namespaced mobhook-* (cannot replace a built-in)"
    else
        bad "#1 every custom rule id is namespaced mobhook-*" "$(printf '%s' "$CUSTOM_IDS" | tr '\n' ' ')"
    fi
    # A capturing group is allowed only where secretGroup names it (#4)
    if awk '
        function check() { t = r; gsub(/\\\(/, "", t); if (t ~ /\([^?]/ && !s) bad = 1 }
        /^\[\[rules\]\]/ { check(); r = ""; s = 0 }
        /^regex = / { r = $0 }
        /^secretGroup/ { s = 1 }
        END { check(); exit bad }' "$GITLEAKS_TOML"; then
        ok "#4 capturing groups only in rules that name secretGroup"
    else
        bad "#4 capturing groups only in rules that name secretGroup"
    fi

    # --- #1 built-in rules not weakened: generic assignments still detected
    P1="$G/generic"; mkdir -p "$P1"
    {
        echo "password = \"$(rnd 20)\""
        echo "client_secret: '$(rnd 24)'"
        echo "auth_token=$(rnd 28)"
        echo "API_KEY = \"$(rnd 32)\""
        echo "private_key_id = \"$(rnd 40 a-f0-9)\""
    } > "$P1/config.yaml"
    ( cd "$P1" && gl dir --redact --report-path "$G/def.json" --report-format json . ) >/dev/null 2>&1
    ( cd "$P1" && gl dir --redact --config "$GITLEAKS_TOML" --report-path "$G/ours.json" --report-format json . ) >/dev/null 2>&1
    DEF_N="$(jq '[.[] | select(.RuleID == "generic-api-key")] | length' "$G/def.json")"
    OURS_N="$(jq '[.[] | select(.RuleID == "generic-api-key")] | length' "$G/ours.json")"
    if [ "$DEF_N" -gt 0 ] && [ "$OURS_N" = "$DEF_N" ]; then
        ok "#1 built-in generic-api-key fully active with our config ($OURS_N of $DEF_N)"
    else
        bad "#1 built-in generic-api-key fully active with our config" "ours=$OURS_N defaults=$DEF_N"
    fi

    # --- custom rules: positive + negative samples, redaction of every rule
    P2="$G/rules"; mkdir -p "$P2/lib" "$P2/android/app"
    TAILS="$G/tails.txt"; : > "$TAILS"
    plant() {  # plant <file> <line> <secret-value>  (records the value's tail)
        mkdir -p "$(dirname "$P2/$1")"
        printf '%s\n' "$2" >> "$P2/$1"
        printf '%s\n' "${3: -16}" >> "$TAILS"
    }
    V="AAAA$(rnd 7 'A-Za-z0-9_-'):APA91b$(rnd 134 'A-Za-z0-9_-')"
    plant lib/fcm.dart "const serverKey = '$V';" "$V"
    V="$(rnd 16)"
    plant android/app/build.gradle "        storePassword \"$V\"" "$V"
    V="$(rnd 16)"
    plant android/app/build.gradle.kts "        keyPassword = \"$V\"" "$V"
    V="$(rnd 16)"
    plant android/app/release.gradle "        storePassword System.getenv(\"STORE_PASSWORD\") ?: \"$V\"" "$V"
    V="$(rnd 16)"
    plant android/app/release.gradle.kts "        keyPassword = keystoreProperties[\"keyPassword\"] as String? ?: \"$V\"" "$V"
    V="$(rnd 16)"
    plant android/key.properties "storePassword=$V" "$V"
    V="$(rnd 16)"
    plant android/gradle.properties "MYAPP_UPLOAD_KEY_PASSWORD=$V" "$V"
    V="$(rnd 40)"
    plant lib/api.dart "  final h = {'Authorization': 'Bearer $V'};" "$V"
    V="EAAB$(rnd 120)"
    plant lib/fb.dart "  login('$V');" "$V"
    # Shapes whose OLD custom rules captured only the prefix, so --redact left
    # the tail in the report (now handled by the built-in rules)
    V="AKIA$(rnd 16 'A-Z2-7')"
    plant lib/aws.dart "const awsKeyId = '$V';" "$V"
    V="ghs""_$(rnd 36)"
    plant lib/gh.dart "  useToken('$V');" "$V"
    V="sk""_live_$(rnd 32)"
    plant lib/pay.dart "  Stripe.init('$V');" "$V"
    # negatives (must NOT match a custom rule)
    mkdir -p "$P2/neg/android"
    {
        echo "storePassword keystoreProperties['storePassword']"
        echo "keyPassword System.getenv(\"KEY_PASSWORD\")"
        echo "storePassword = \"\${System.getenv('STORE_PASSWORD')}\""
        echo "debug { storePassword 'android' }"
        echo "storePassword System.getenv(\"STORE_PASSWORD\") ?: 'android'"
    } > "$P2/neg/android/build.gradle"
    printf 'storePassword=${STORE_PASSWORD}\n# keyPassword=commentedout\nkeyAlias=upload\n' > "$P2/neg/android/key.properties"
    {
        echo "final h = {'Authorization': 'Bearer \$token'};"
        echo "final g = 'Bearer \${session.accessToken}';"
        echo "const k = 'AAAA$(rnd 7):APA91bshort';"
        echo "const device = '$(rnd 22):APA91b$(rnd 134)';"
        echo "const fb = 'EAABshort';"
    } > "$P2/neg/negatives.dart"

    ( cd "$P2" && gl dir --redact -v --config "$GITLEAKS_TOML" --report-path "$G/rules.json" --report-format json . ) > "$G/rules.out" 2>&1
    assert_eq "custom-rule samples => gitleaks exit 1" "1" "$?"
    for id in $CUSTOM_IDS; do
        if jq -e --arg r "$id" '[.[] | select(.RuleID == $r and (.File | startswith("neg/") | not))] | length > 0' "$G/rules.json" >/dev/null; then
            ok "positive sample detected: $id"
        else
            bad "positive sample detected: $id" "add a planted sample for every custom rule"
        fi
    done
    if jq -e '[.[] | select((.File | startswith("neg/")) and (.RuleID | startswith("mobhook-")))] | length == 0' "$G/rules.json" >/dev/null; then
        ok "negative samples: no custom rule fires on references/placeholders/short values"
    else
        bad "negative samples: no custom rule fires" "$(jq -r '[.[] | select(.File | startswith("neg/")) | .RuleID + "@" + .File] | join(" ")' "$G/rules.json")"
    fi
    for f in android/app/release.gradle android/app/release.gradle.kts; do
        if jq -e --arg f "$f" '[.[] | select(.File == $f and .RuleID == "mobhook-android-signing-password-gradle")] | length == 1' "$G/rules.json" >/dev/null; then
            ok "#B14 '?: \"literal\"' fallback password detected in $f"
        else
            bad "#B14 '?: \"literal\"' fallback password detected in $f"
        fi
    done
    leaked=0
    while IFS= read -r t; do
        [ -n "$t" ] || continue
        if grep -qF -- "$t" "$G/rules.json" "$G/rules.out"; then leaked=$((leaked + 1)); fi
    done < "$TAILS"
    assert_eq "#4 --redact: no planted value tail in JSON report or -v output (all rules)" "0" "$leaked"

    # the same through git mode (history)
    git -C "$P2" init -q 2>/dev/null; gitc "$P2" add -A; gitc "$P2" commit -qm planted
    ( cd "$P2" && gl git --redact -v --config "$GITLEAKS_TOML" --report-path "$G/rules-git.json" --report-format json . ) > "$G/rules-git.out" 2>&1
    leaked=0
    while IFS= read -r t; do
        [ -n "$t" ] || continue
        if grep -qF -- "$t" "$G/rules-git.json" "$G/rules-git.out"; then leaked=$((leaked + 1)); fi
    done < "$TAILS"
    assert_eq "#4 --redact in git mode: no planted value tail in JSON or -v output" "0" "$leaked"

    # --- #2/#3 allowlist: repo-relative, anchored, not over-broad
    P3="$G/allow"; mkdir -p "$P3"
    LINE="API_TOKEN=$FAKE_GH_TOKEN"
    for f in build/out.txt android/app/build/x.txt .dart_tool/x.txt pubspec.lock .hook-reports/x.json .entire/x.txt .mobhook-ci/x.txt ios/Pods/Lib/x.m \
             test/data.txt integration_test/x.txt lib/foo_test.dart README.md notes.lock \
             packages/a/build/x.txt samples/x.txt examples/x.txt .env key.properties \
             contest/data.txt .env.example lib/secrets.txt; do
        mkdir -p "$(dirname "$P3/$f")"; echo "$LINE" > "$P3/$f"
    done
    head -c 64 /dev/urandom > "$P3/release.p12"
    ( cd "$P3" && gl dir --redact --config "$GITLEAKS_TOML" --report-path "$G/allow.json" --report-format json . ) > /dev/null 2>&1
    flagged() { jq -e --arg f "$1" '[.[] | select(.File == $f)] | length > 0' "$G/allow.json" >/dev/null 2>&1; }
    for f in test/data.txt integration_test/x.txt lib/foo_test.dart README.md notes.lock \
             packages/a/build/x.txt samples/x.txt examples/x.txt .env key.properties contest/data.txt lib/secrets.txt release.p12 \
             build/out.txt android/app/build/x.txt .dart_tool/x.txt .hook-reports/x.json .entire/x.txt .mobhook-ci/x.txt; do
        if flagged "$f"; then ok "#3/#B13 committed content is scanned: $f"; else bad "#3/#B13 committed content is scanned: $f"; fi
    done
    for f in pubspec.lock .env.example ios/Pods/Lib/x.m; do
        if flagged "$f"; then bad "#3 allowlist still ignores: $f"; else ok "#3 allowlist still ignores: $f"; fi
    done
    if jq -e 'all(.[]; .File | startswith("/") | not)' "$G/allow.json" >/dev/null; then ok "#2 findings carry repo-relative paths"; else bad "#2 findings carry repo-relative paths"; fi
    case "$P3" in */build/*) ok "#2 the scanned repo sits under an absolute parent dir named build/" ;; *) bad "#2 sandbox under build/" ;; esac

    # ─── e2e: real script.sh with real gitleaks (stub mobsfscan/semgrep) ───
    section "Real gitleaks e2e: script.sh scans pushed history (#8 #2 #3 #9)"

    e2e_case() {  # e2e_case <name> — new_case with the real gitleaks on PATH
        new_case "$1"
        rm -f "$BIN/gitleaks"
        ln -s "$REAL_GITLEAKS" "$BIN/gitleaks"
    }

    e2e_case e2e_add_delete
    commit_file "lib/config.dart" "const t = '$FAKE_GH_TOKEN';"
    gitc "$PROJ" rm -q lib/config.dart && gitc "$PROJ" commit -qm "remove secret"
    echo "refs/heads/main $(git -C "$PROJ" rev-parse HEAD) refs/heads/main $C1" > "$PUSH"
    run_local
    assert_eq "#8 secret added then deleted in the pushed range => exit 1" "1" "$RC"
    assert_not_contains "e2e console has no token" "$OUT" "$FAKE_BODY"
    assert_not_contains "e2e JSON report has no token" "$PROJ/.hook-reports/gitleaks-report.json" "$FAKE_BODY"
    assert_not_contains "#9 e2e reports carry no absolute path" "$PROJ/.hook-reports/gitleaks-report.json" "$TEST_ROOT"
    assert_not_contains "#9 e2e markdown carries no absolute path" "$PROJ/.hook-reports/security-scan-report.md" "$TEST_ROOT"
    assert_not_contains "#9 e2e report carries no author email" "$PROJ/.hook-reports/gitleaks-report.json" "tester@example.invalid"
    assert_eq "#2 e2e finding path is repo-relative" "lib/config.dart" "$(jq -r '.[0].File' "$PROJ/.hook-reports/gitleaks-report.json")"

    # .gitleaksignore with the repo-relative fingerprint silences exactly that finding
    jq -r '.[0].Fingerprint' "$PROJ/.hook-reports/gitleaks-report.json" > "$PROJ/.gitleaksignore"
    run_local
    assert_eq "#2 repo-relative .gitleaksignore fingerprint matches => exit 0" "0" "$RC"

    e2e_case e2e_ignored_env
    echo ".env" > "$PROJ/.gitignore"; gitc "$PROJ" add .gitignore; gitc "$PROJ" commit -qm gi
    echo "API_TOKEN=$FAKE_GH_TOKEN" > "$PROJ/.env"
    echo "refs/heads/main $(git -C "$PROJ" rev-parse HEAD) refs/heads/main $C1" > "$PUSH"
    run_local
    assert_eq "#8 gitignored local .env does not block the push" "0" "$RC"

    e2e_case e2e_new_branch_old_secret
    commit_file "lib/old.dart" "const t = '$FAKE_GH_TOKEN';"
    gitc "$PROJ" update-ref refs/remotes/origin/main "$(git -C "$PROJ" rev-parse HEAD)"
    gitc "$PROJ" checkout -qb feat; commit_file "lib/new.dart" "void f() {}"
    echo "refs/heads/feat $(git -C "$PROJ" rev-parse HEAD) refs/heads/feat $ZERO_SHA" > "$PUSH"
    run_local
    assert_eq "#8 new branch: commits already on the remote are not rescanned" "0" "$RC"

    e2e_case e2e_merge_secret
    gitc "$PROJ" checkout -qb side "$C1"; commit_file "side.txt" "side"
    gitc "$PROJ" checkout -q main
    gitc "$PROJ" merge -q --no-commit side >/dev/null 2>&1
    echo "const t = '$FAKE_GH_TOKEN';" > "$PROJ/evil.dart"; gitc "$PROJ" add evil.dart
    gitc "$PROJ" commit -qm "merge side"
    echo "refs/heads/main $(git -C "$PROJ" rev-parse HEAD) refs/heads/main $C2" > "$PUSH"
    if git -C "$PROJ" log -1 --format= --diff-merges=remerge HEAD >/dev/null 2>&1; then
        run_local
        assert_eq "#8 secret introduced inside a merge commit => exit 1" "1" "$RC"
    else
        skip "#8 merge-commit secret" "git < 2.36 (no --diff-merges=remerge)"
    fi

    e2e_case e2e_signing_add_delete
    head -c 64 /dev/urandom > "$PROJ/upload.jks"; gitc "$PROJ" add upload.jks; gitc "$PROJ" commit -qm key
    gitc "$PROJ" rm -q upload.jks; gitc "$PROJ" commit -qm rm
    echo "refs/heads/main $(git -C "$PROJ" rev-parse HEAD) refs/heads/main $C1" > "$PUSH"
    run_local
    assert_eq "#3 keystore added then deleted in the pushed range => exit 1" "1" "$RC"
    assert_contains "#3 keystore named" "$OUT" '"upload.jks"'

    # ─── e2e: real ci-security-scan.sh with real gitleaks ───
    section "Real gitleaks e2e: ci-security-scan.sh (#8 history + tree, #2 #9)"

    ci_e2e_case() {
        new_case "$1"
        # wrapper: answers the version probe with the pinned version, runs the real binary otherwise
        printf '#!/bin/bash\n[ "${1:-}" = version ] && { echo %s; exit 0; }\nexec "%s" "$@"\n' \
            "$PINNED_GITLEAKS" "$REAL_GITLEAKS" > "$TOOLS/bin/gitleaks"
        chmod +x "$TOOLS/bin/gitleaks"
        GL_SHA_OVERRIDE="$(sha256_file "$TOOLS/bin/gitleaks")"
    }

    ci_e2e_case ci_e2e_add_delete
    commit_file "lib/config.dart" "const t = '$FAKE_GH_TOKEN';"
    gitc "$PROJ" rm -q lib/config.dart && gitc "$PROJ" commit -qm "remove secret"
    echo "API_TOKEN=$FAKE_GH_TOKEN" > "$PROJ/.env"          # untracked: never scanned
    run_ci
    assert_eq "#8 ci: secret added then deleted in BASE..HEAD => exit 1" "1" "$RC"
    assert_eq "#8 ci: exactly the history finding (untracked .env ignored)" "1" "$(jq -r .gitleaks.issues "$SUM")"
    assert_not_contains "ci e2e console has no token" "$OUT" "$FAKE_BODY"
    assert_not_contains "ci e2e JSON has no token" "$PROJ/.hook-reports/gitleaks-report.json" "$FAKE_BODY"
    if grep -rqF -- "$TEST_ROOT" "$PROJ/.hook-reports"; then bad "#9 ci reports carry no absolute path"; else ok "#9 ci reports carry no absolute path"; fi

    ci_e2e_case ci_e2e_tree
    gitc "$PROJ" checkout -q "$C1"
    commit_file "lib/old.dart" "const t = '$FAKE_GH_TOKEN';"
    gitc "$PROJ" update-ref refs/remotes/origin/main "$(git -C "$PROJ" rev-parse HEAD)"
    commit_file "lib/new.dart" "void f() {}"
    run_ci
    assert_eq "#8 ci: secret already on the base branch is caught by the tree scan" "1" "$RC"
    assert_eq "#8 ci: tree finding scope" "tree" "$(jq -r '.[0].ScanScope' "$PROJ/.hook-reports/gitleaks-report.json")"
    assert_eq "#2 ci: tree finding path is repo-relative" "lib/old.dart" "$(jq -r '.[0].File' "$PROJ/.hook-reports/gitleaks-report.json")"
    jq -r '.[0].Fingerprint' "$PROJ/.hook-reports/gitleaks-report.json" > "$PROJ/.gitleaksignore"
    gitc "$PROJ" add .gitleaksignore; gitc "$PROJ" commit -qm ignore
    run_ci
    assert_eq "#2 ci: committed repo-relative .gitleaksignore matches the tree finding" "0" "$RC"

    ci_e2e_case ci_e2e_clean
    run_ci
    assert_eq "ci e2e clean repo => exit 0" "0" "$RC"


    # ─── Round 3 regressions with the real gitleaks ───
    section "Real gitleaks e2e: round 3 (#F3)"

    ci_e2e_case ci_e2e_f3_case
    sha="$(printf 'API_TOKEN=%s\n' "$FAKE_GH_TOKEN" | git -C "$PROJ" hash-object -w --stdin)"
    gitc "$PROJ" update-index --add --cacheinfo "100644,$sha,lib/Config.dart"
    sha="$(printf 'plain\n' | git -C "$PROJ" hash-object -w --stdin)"
    gitc "$PROJ" update-index --add --cacheinfo "100644,$sha,lib/config.dart"
    gitc "$PROJ" commit -qm collide
    gitc "$PROJ" update-ref refs/remotes/origin/main "$(git -C "$PROJ" rev-parse HEAD)"
    commit_file "lib/new.dart" "void f() {}"
    run_ci
    assert_eq "#F3 e2e ci: secret in lib/Config.dart next to lib/config.dart (on the base) => exit 1" "1" "$RC"
    if jq -e '[.[] | select(.File == "lib/Config.dart" and .ScanScope == "tree")] | length > 0' "$PROJ/.hook-reports/gitleaks-report.json" >/dev/null; then
        ok "#F3 e2e ci: found by the tree scan at its real path"
    else
        bad "#F3 e2e ci: found by the tree scan at its real path"
    fi
    assert_eq "#R4c e2e ci: the colliding secret is reported once (no duplicate from the main export)" "1" \
        "$(jq '[.[] | select(.ScanScope == "tree")] | length' "$PROJ/.hook-reports/gitleaks-report.json")"

    # ─── Round 2 regressions with the real gitleaks ───
    section "Real gitleaks e2e: round 2 (#B2 #B3 #B5 #B6 #B7)"

    e2e_case e2e_b6_message
    commit_file "lib/k.dart" "const t = '$FAKE_GH_TOKEN';"
    gitc "$PROJ" commit -q --amend -m "add key

Co-Authored-By: Fake Person <fake.person@example.invalid>
Signed-off-by: Other Fake <other.fake@example.invalid>"
    echo "refs/heads/main $(git -C "$PROJ" rev-parse HEAD) refs/heads/main $C1" > "$PUSH"
    run_local
    assert_eq "#B6 e2e local: secret found" "1" "$RC"
    if grep -Eq "$EMAIL_RE" "$PROJ/.hook-reports"/*; then bad "#B6 e2e local: no email address in any report"; else ok "#B6 e2e local: no email address in any report"; fi

    e2e_case e2e_b7_blob_tag
    BLOB="$(printf 'API_TOKEN=%s\n' "$FAKE_GH_TOKEN" | git -C "$PROJ" hash-object -w --stdin)"
    gitc "$PROJ" tag leaked-blob "$BLOB"
    echo "refs/tags/leaked-blob $BLOB refs/tags/leaked-blob $ZERO_SHA" > "$PUSH"
    run_local
    assert_eq "#B7 e2e: tag pointing at a blob with a secret => exit 1" "1" "$RC"
    TREE="$(git -C "$PROJ" mktree <<< "100644 blob $BLOB	leak.env")"
    gitc "$PROJ" tag -a -m t leaked-tree "$TREE"
    echo "refs/tags/leaked-tree $(git -C "$PROJ" rev-parse leaked-tree) refs/tags/leaked-tree $ZERO_SHA" > "$PUSH"
    run_local
    assert_eq "#B7 e2e: annotated tag pointing at a tree with a secret => exit 1" "1" "$RC"
    assert_contains "#R4g e2e: finding in a pushed tree names the tree" "$OUT" "(tree $TREE)"
    assert_not_contains "#R4g e2e: no empty '(commit )' label" "$OUT" "(commit )"
    assert_not_contains "#B7 e2e: no token in console" "$OUT" "$FAKE_BODY"

    e2e_case e2e_b3_octopus
    for b in o1 o2; do gitc "$PROJ" checkout -qb "$b" "$C1"; commit_file "$b.txt" "$b"; done
    gitc "$PROJ" checkout -q main
    gitc "$PROJ" merge -q --no-commit o1 o2 >/dev/null 2>&1
    echo "const t = '$FAKE_GH_TOKEN';" > "$PROJ/octo.dart"; gitc "$PROJ" add octo.dart
    gitc "$PROJ" commit -qm "octopus"
    echo "refs/heads/main $(git -C "$PROJ" rev-parse HEAD) refs/heads/main $C2" > "$PUSH"
    run_local
    assert_eq "#B3 e2e local: secret added inside an octopus merge => exit 1" "1" "$RC"

    ci_e2e_case ci_e2e_b3_octopus
    for b in o1 o2; do gitc "$PROJ" checkout -qb "$b" "$C1"; commit_file "$b.txt" "$b"; done
    gitc "$PROJ" checkout -q main
    gitc "$PROJ" merge -q --no-commit o1 o2 >/dev/null 2>&1
    echo "const t = '$FAKE_GH_TOKEN';" > "$PROJ/octo.dart"; gitc "$PROJ" add octo.dart
    gitc "$PROJ" commit -qm "octopus"
    gitc "$PROJ" rm -q octo.dart && gitc "$PROJ" commit -qm "rm"
    run_ci
    assert_eq "#B3 e2e ci: secret added inside an octopus merge (then deleted) => exit 1" "1" "$RC"
    assert_eq "#B3 e2e ci: found in history" "history" "$(jq -r '.[0].ScanScope' "$PROJ/.hook-reports/gitleaks-report.json" 2>/dev/null)"

    ci_e2e_case ci_e2e_b5_encoding
    printf '*.txt working-tree-encoding=UTF-16LE\n' > "$PROJ/.gitattributes"
    printf 'API_TOKEN=%s\n' "$FAKE_GH_TOKEN" | iconv -f UTF-8 -t UTF-16LE > "$PROJ/creds.txt"
    gitc "$PROJ" add -A && gitc "$PROJ" commit -qm "encoded"
    gitc "$PROJ" update-ref refs/remotes/origin/main "$(git -C "$PROJ" rev-parse HEAD)"
    commit_file "lib/new.dart" "void f() {}"
    run_ci
    assert_eq "#B5 e2e ci: secret in a working-tree-encoding=UTF-16LE file on the base => tree scan exit 1" "1" "$RC"
    assert_eq "#B5 e2e ci: found by the tree scan" "tree" "$(jq -r '.[0].ScanScope' "$PROJ/.hook-reports/gitleaks-report.json")"

    ci_e2e_case ci_e2e_b2_shallow
    src="$CASE_DIR/src"
    git init -q "$src" 2>/dev/null; git -C "$src" symbolic-ref HEAD refs/heads/main
    echo 1 > "$src/m1"; gitc "$src" add -A; gitc "$src" commit -qm m1
    gitc "$src" checkout -qb feat
    echo "const t = '$FAKE_GH_TOKEN';" > "$src/k.dart"; gitc "$src" add -A; gitc "$src" commit -qm add
    gitc "$src" rm -q k.dart; gitc "$src" commit -qm rm
    for i in 1 2 3; do echo "$i" > "$src/f$i"; gitc "$src" add -A; gitc "$src" commit -qm "f$i"; done
    rm -rf "$PROJ"; git clone -q --depth 2 --branch feat --single-branch "file://$src" "$PROJ" 2>/dev/null
    run_ci
    assert_eq "#B2 e2e ci: add-then-delete secret below the clone depth => exit 1" "1" "$RC"
    assert_eq "#B2 e2e ci: the deleted secret is the finding" "k.dart" "$(jq -r '.[0].File' "$PROJ/.hook-reports/gitleaks-report.json" 2>/dev/null)"
fi

# ─── Summary ───────────────────────────────────────────────────────────────

echo ""
echo "================================================================"
echo " Preset script tests: PASS $PASS  FAIL $FAIL  SKIP $SKIP"
echo "================================================================"
[ "$FAIL" -eq 0 ]
