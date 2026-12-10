#!/usr/bin/env bash

# Stop-ship scan before the repo goes public.
#
# Environment:
#   MY_IP           required, the operator's IPv4 address(es), comma-separated
#   AWS_ACCOUNT_ID  required, 12 digits
#   SCAN_WORDS_FILE required, a file of words, one per line, that must appear nowhere: file
#                   contents, commit messages, author fields or path names, in history or in
#                   the working tree. Matched as case-insensitive fixed substrings. Keep it
#                   outside the scanned working tree (or git-ignored), or the scan finds the list.
#   BUDGET_EMAIL    optional, the budget alert address
#   HONEYPOT_IPS    optional, the honeypot's public IPv4 address(es), comma-separated
#   ALLOWED_EMAILS  optional, comma-separated author/committer addresses to accept
#                   besides *@users.noreply.github.com
#   SCAN_SOURCE     optional, the repo to mirror-clone and scan instead of the default, which is
#                   this local repo (so unpushed commits count) plus origin, when it exists
#
# Exit status: 0 clean, 1 a finding, 2 bad or missing input, a missing tool, or a git failure.
# No value is ever printed: only which check failed and the commit or path.

set -euo pipefail

DEPENDENCIES=(git grep mktemp awk xargs sed sort tr wc)
SCRIPT_NAME=$(basename "$0")
KEY_RE='(AKIA|ASIA)[0-9A-Z]{16}'
PATH_RE='(^|/)(\.env|[^/]*\.pem|[^/]*\.key|cdk\.out|cdk\.context\.json)$'
IPV4_OCTET='(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])'
IPV4_RE="^(${IPV4_OCTET}\\.){3}${IPV4_OCTET}\$"

function usage() {
    cat <<EOM >&2

Mirror-clones this local repo and fetches origin into it (or mirror-clones SCAN_SOURCE
instead), then scans every object reachable from any ref
(blobs including binaries, trees, commit messages, tags), plus this working tree (tracked
and untracked files, not ignored ones). Fails on: the operator's IP(s), the AWS account ID,
the budget email, the honeypot IP(s), AWS access key IDs, author or committer emails that
are not GitHub noreply addresses, Co-Authored-By trailers in commit messages, words listed
in SCAN_WORDS_FILE (in contents, commit messages, author fields or path names), and .env,
*.pem, *.key, cdk.out/ or cdk.context.json ever committed. Keep SCAN_WORDS_FILE outside
the scanned working tree (or git-ignored), or the scan finds the list itself.

The email and commit-message checks fail on any history that has not yet been rewritten
to noreply authors and clean messages. That fail is intended: rewrite the history first.

usage: MY_IP=<ip>[,<ip>...] AWS_ACCOUNT_ID=<12 digits> SCAN_WORDS_FILE=<file>
       [BUDGET_EMAIL=<addr>]
       [HONEYPOT_IPS=<ip>[,<ip>...]] [ALLOWED_EMAILS=<addr>[,...]] [SCAN_SOURCE=<url or path>]
       ${SCRIPT_NAME}

exit status: 0 clean, 1 a finding, 2 bad input, dependency or git error

dependencies: ${DEPENDENCIES[*]}

EOM
    exit 2
}

function die() {
    echo "Error: $*" >&2
    exit 2
}

function main() {
    [ "$#" -eq 0 ] || usage
    exit_on_missing_tools "${DEPENDENCIES[@]}"
    local my_ips honeypot_ips
    my_ips=$(ip_list MY_IP "${MY_IP:-}") || exit 2
    honeypot_ips=""
    if [ -n "${HONEYPOT_IPS:-}" ]; then
        honeypot_ips=$(ip_list HONEYPOT_IPS "$HONEYPOT_IPS") || exit 2
    fi
    [[ "${AWS_ACCOUNT_ID:-}" =~ ^[0-9]{12}$ ]] || die "AWS_ACCOUNT_ID must be 12 digits"
    if [ -n "${BUDGET_EMAIL:-}" ] && ! [[ "$BUDGET_EMAIL" =~ ^[^@[:space:]]+@[^@[:space:]]+$ ]]; then
        die "BUDGET_EMAIL is not an email address"
    fi
    [ -n "${SCAN_WORDS_FILE:-}" ] || die "SCAN_WORDS_FILE is required"
    { [ -f "$SCAN_WORDS_FILE" ] && [ -r "$SCAN_WORDS_FILE" ]; } || die "SCAN_WORDS_FILE is not a readable file"
    match grep -q '[^[:space:]]' "$SCAN_WORDS_FILE" || die "SCAN_WORDS_FILE has no word"
    git rev-parse --is-inside-work-tree &>/dev/null || die "run this inside the repo"

    WORK=$(mktemp -d)
    trap 'rm -rf "$WORK"' EXIT
    sed -e 's/\r//g' -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//' -e '/^$/d' \
        "$SCAN_WORDS_FILE" >"${WORK}/words" || die "could not read SCAN_WORDS_FILE"
    MIRROR="${WORK}/mirror.git"
    # --no-local: a local path is fetched like a remote, so only reachable objects arrive.
    if [ -n "${SCAN_SOURCE:-}" ]; then
        git clone --quiet --mirror --no-local -- "$SCAN_SOURCE" "$MIRROR" &>/dev/null || die "could not mirror-clone SCAN_SOURCE"
    else
        local top origin rc=0
        top=$(git rev-parse --show-toplevel) || die "git rev-parse failed"
        git clone --quiet --mirror --no-local -- "$top" "$MIRROR" &>/dev/null || die "could not mirror-clone the local repo"
        origin=$(git config --get remote.origin.url) || rc=$?
        [ "$rc" -le 1 ] || die "could not read the git config"
        if [ "$rc" -eq 0 ]; then
            git -C "$MIRROR" fetch --quiet -- "$origin" '+refs/*:refs/origin/*' || die "could not fetch origin"
        fi
    fi
    git -C "$MIRROR" cat-file --batch-all-objects --batch >"${WORK}/objects" || die "could not read the mirror's objects"
    git -C "$MIRROR" rev-list --all >"${WORK}/revs" || die "git rev-list failed"
    [ -s "${WORK}/revs" ] || die "the mirror has no commits"

    local found=0 ip
    # Each IP also in its dashed form, as in EC2 host names (ec2-198-51-100-9.compute-1...).
    for ip in $my_ips; do scan MY_IP -F -w -e "$ip" -e "${ip//./-}" || found=1; done
    for ip in $honeypot_ips; do scan HONEYPOT_IPS -F -w -e "$ip" -e "${ip//./-}" || found=1; done
    scan AWS_ACCOUNT_ID -F -w -e "$AWS_ACCOUNT_ID" || found=1
    if [ -n "${BUDGET_EMAIL:-}" ]; then scan BUDGET_EMAIL -F -i -e "$BUDGET_EMAIL" || found=1; fi
    scan "an AWS access key ID" -E -e "$KEY_RE" || found=1
    scan "a listed word" -F -i -f "${WORK}/words" || found=1
    scan_paths || found=1
    scan_word_paths || found=1
    scan_emails || found=1
    scan_messages || found=1

    if [ "$found" -ne 0 ]; then
        echo "FAIL: fix the findings above (rewrite history if they are in a commit) before going public" >&2
        exit 1
    fi
    echo "OK: no finding in the mirrored history or in the working tree"
}

# Prints the validated IPv4 list space-separated, or fails without echoing the value.
function ip_list() {
    local name="$1" raw="$2" item out=""
    [ -n "$raw" ] || { echo "Error: ${name} is required" >&2; return 1; }
    local -a items
    IFS=',' read -r -a items <<<"$raw"
    [[ "$raw" != *, ]] || { echo "Error: ${name} has an empty entry" >&2; return 1; }
    for item in "${items[@]}"; do
        item="${item//[[:space:]]/}"
        [[ "$item" =~ $IPV4_RE ]] || { echo "Error: ${name} has an entry that is not an IPv4 address" >&2; return 1; }
        out+="${item} "
    done
    echo "$out"
}

# match TOOL... : runs a grep-like command; 0 match, 1 none, exit 2 on any other status or
# on any stderr output (e.g. a file it could not read), which is never printed.
function match() {
    local rc=0 err
    err=$("$@" 2>&1 >/dev/null) || rc=$?
    [ "$rc" -le 1 ] || die "$1 failed (status ${rc})"
    [ -z "$err" ] || die "$1 could not read a file"
    return "$rc"
}

# Drops each line holding a listed word (same grep as detection) and counts them instead,
# so a path never prints one.
function redact() {
    local in="${WORK}/redact" rc=0 n
    cat >"$in"
    grep -v -F -i -f "${WORK}/words" "$in" || rc=$?
    [ "$rc" -le 1 ] || die "grep failed"
    n=$(grep -c -F -i -f "${WORK}/words" "$in") || [ "$n" = 0 ] || die "grep failed"
    [ "$n" -eq 0 ] || echo "  (${n} path(s) holding a listed word)"
}

# scan NAME GREP_FLAGS... -e PATTERN : history (every object of the mirror) and working tree.
function scan() {
    local name="$1"
    shift
    local clean=0
    if match grep -q -a "$@" -- "${WORK}/objects"; then
        echo "Finding: ${name} appears in git history, at:" >&2
        where "$@" | redact >&2
        clean=1
    fi
    if match git grep -q --untracked "$@"; then
        echo "Finding: ${name} appears in the working tree:" >&2
        git grep -l -z --untracked "$@" 2>/dev/null | tr '\0' '\n' | redact >&2 || true
        clean=1
    fi
    return "$clean"
}

# Locations of a history hit: first commit:path per path, then commits whose message matches.
function where() {
    xargs -a "${WORK}/revs" git -C "$MIRROR" grep -l -z "$@" 2>/dev/null | tr '\0' '\n' \
        | awk '!seen[substr($0, index($0, ":") + 1)]++ { print "  " $0 }' || true
    local -a log_flags=()
    local w
    while [ "$#" -gt 0 ]; do
        case "$1" in
            -e) log_flags+=("--grep=$2"); shift ;;
            -f) while IFS= read -r w; do log_flags+=("--grep=$w"); done <"$2"; shift ;;
            -w) ;;  # git log --grep has no word mode
            *) log_flags+=("$1") ;;
        esac
        shift
    done
    git -C "$MIRROR" log --all --format='  commit message %H' "${log_flags[@]}" || true
    echo "  (or a tag, an author field, or a path name)"
}

function scan_paths() {
    # Every commit's full tree: rev-list --objects names a blob only once, so a .env with the
    # same bytes as another file would be missed.
    local c
    while read -r c; do
        git -C "$MIRROR" ls-tree -r -t -z --name-only "$c" || die "git ls-tree failed"
    done <"${WORK}/revs" | tr '\0' '\n' >"${WORK}/paths" || die "git ls-tree failed"
    if match grep -q -E "$PATH_RE" "${WORK}/paths"; then
        echo "Finding: a secret or CDK output path was committed:" >&2
        grep -E "$PATH_RE" "${WORK}/paths" | sort -u | sed 's/^/  /' | redact >&2
        return 1
    fi
    return 0
}

# Names holding a listed word: paths in history (from scan_paths), paths in the working tree,
# and ref names (branches, tags), which no object holds. Counts only: names would print words.
function scan_word_paths() {
    git ls-files -z -co --exclude-standard | tr '\0' '\n' >"${WORK}/tree_paths" || die "git ls-files failed"
    git -C "$MIRROR" for-each-ref --format='%(refname)' >"${WORK}/refs" || die "git for-each-ref failed"
    local clean=0 f where n
    for f in paths tree_paths refs; do
        if match grep -q -F -i -f "${WORK}/words" "${WORK}/${f}"; then
            case "$f" in
                paths) where="path name(s) in git history" ;;
                tree_paths) where="path name(s) in the working tree" ;;
                refs) where="branch or tag name(s)" ;;
            esac
            n=$(grep -F -i -f "${WORK}/words" "${WORK}/${f}" | sort -u | wc -l) || die "grep failed"
            echo "Finding: a listed word appears in ${n} ${where}" >&2
            clean=1
        fi
    done
    if [ "$clean" -ne 0 ]; then
        echo "  locate them locally: git log --all --name-only --format= | grep -F -i -f <list>; git ls-files -co --exclude-standard | grep -F -i -f <list>; git for-each-ref | grep -F -i -f <list>" >&2
    fi
    return "$clean"
}

function scan_emails() {
    git -C "$MIRROR" log --all --format='%H%x09%ae%x09%ce' >"${WORK}/emails" || die "git log failed"
    local allowed=",${ALLOWED_EMAILS:-},"
    allowed="${allowed//[[:space:]]/}"
    local bad
    bad=$(awk -F'\t' -v allowed="$allowed" '{
        for (i = 2; i <= 3; i++) {
            e = tolower($i)
            if (e == "" || (e !~ /@users\.noreply\.github\.com$/ && index(tolower(allowed), "," e ",") == 0)) { print $1; break }
        }
    }' "${WORK}/emails") || die "awk failed"
    if [ -n "$bad" ]; then
        echo "Finding: commits with an author or committer email that is not a GitHub noreply address:" >&2
        echo "$bad" | sed 's/^/  /' >&2
        return 1
    fi
    return 0
}

function scan_messages() {
    local bad
    bad=$(git -C "$MIRROR" log --all --format=%H -i --grep='^co-authored-by:') || die "git log failed"
    if [ -n "$bad" ]; then
        echo "Finding: commit messages with a Co-Authored-By trailer:" >&2
        echo "$bad" | sed 's/^/  /' >&2
        return 1
    fi
    return 0
}

function exit_on_missing_tools() {
    for cmd in "$@"; do
        if command -v "$cmd" &>/dev/null; then
            continue
        fi
        printf "Error: Required tool '%s' is not installed or not in PATH\n" "$cmd" >&2
        exit 2
    done
}

if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
    main "$@"
    exit 0
fi
