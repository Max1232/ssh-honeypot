#!/usr/bin/env bash

# Run a command in the safe-read container: the only way code may read data/events/ or data/tty/.
#
# Usage: scripts/analysis_run.sh python -m analysis.report ips
#        scripts/analysis_run.sh env HONEYPOT_DATA=1 python -m pytest -p no:cacheprovider -m data -v tests/test_validation.py
#
# Environment:
#   HP_DATA         optional, the data directory (default: data/ in this repo); must hold events/
#   HP_TIMEOUT      optional, seconds before the command is killed (default 1800)
#   MY_IP           passed into the container by name, for the report's scrub
#   AWS_ACCOUNT_ID  passed into the container by name, for the report's scrub
#
# The container has no network, a read-only root, analysis/ and data/ read-only (and, for the validation exit
# test, pyproject.toml and three files of tests/, each read-only), and one writable
# directory, data/derived/, emptied before each run. It runs as the caller's UID with every
# capability dropped. Everything it prints goes to data/derived.log, outside the writable mount, so
# the container cannot turn that file into a link. Only lines from a fixed list of count names
# reach this terminal, so no attacker string, path or traceback does.
#
# Exit status: the command's; 2 bad data directory; 3 docker or the image missing; 4 derived/ not
# writable; 124 timed out; 125 docker run failed; 137 killed (memory limit or timeout -k).

set -uo pipefail

fail() { echo "analysis_run: $2" >&2; exit "$1"; }

repo=$(cd "$(dirname "$0")/.." && pwd)
data=$(realpath -e "${HP_DATA:-$repo/data}" 2>/dev/null) || fail 2 "no data directory"
[[ -d $data/events ]] || fail 2 "no events/ in the data directory"
[[ $repo$data == *,* ]] && fail 2 "path contains a comma (breaks --mount)"
[[ -L $data/derived ]] && fail 2 "data/derived is a symlink"
[[ ${HP_TIMEOUT:-1800} =~ ^[1-9][0-9]*$ ]] || fail 2 "HP_TIMEOUT must be a whole number of seconds"

command -v docker >/dev/null || fail 3 "docker not installed"
timeout 20 docker info >/dev/null 2>&1 || fail 3 "docker daemon not reachable"
docker image inspect hp-analysis >/dev/null 2>&1 ||
  fail 3 "image hp-analysis missing; build: docker buildx build -f docker/analysis.Dockerfile -t hp-analysis --load ."

# Empty derived/: no stale output can look like this run's, and nothing a past run planted
# (a link, a FIFO) survives. find -delete never follows links.
# chmod first: a run can leave a mode-000 directory that find could not read. Errors are hidden,
# since names in derived/ are attacker-chosen. chmod -R does not follow links.
mkdir -p -- "$data/derived" && chmod -R u+rwX -- "$data/derived" 2>/dev/null
find "$data/derived" -mindepth 1 -delete 2>/dev/null && [[ -w $data/derived ]] || fail 4 "cannot empty data/derived"
log=$data/derived.log
rm -f -- "$log"
exec 3>"$log" || fail 4 "cannot write data/derived.log"

docker run --rm --pull never --network none --read-only --cap-drop ALL --security-opt no-new-privileges \
  --user "$(id -u):$(id -g)" --memory 4g --memory-swap 4g --pids-limit 128 \
  --tmpfs /tmp:rw,nosuid,nodev,noexec,size=64m \
  --mount "type=bind,src=$repo/analysis,dst=/app/analysis,readonly" \
  --mount "type=bind,src=$repo/pyproject.toml,dst=/app/pyproject.toml,readonly" \
  --mount "type=bind,src=$repo/tests/__init__.py,dst=/app/tests/__init__.py,readonly" \
  --mount "type=bind,src=$repo/tests/conftest.py,dst=/app/tests/conftest.py,readonly" \
  --mount "type=bind,src=$repo/tests/test_validation.py,dst=/app/tests/test_validation.py,readonly" \
  --mount "type=bind,src=$data,dst=/app/data,readonly" \
  --mount "type=bind,src=$data/derived,dst=/app/data/derived" \
  -e MY_IP -e AWS_ACCOUNT_ID \
  hp-analysis timeout -k 10 "${HP_TIMEOUT:-1800}" "$@" >&3 2>&3
rc=$?
exec 3>&-

names='lookup ips|skipped ips|unreadable files|sessions|scan sources|report lines|map unplaced'
names+='|validation passed|validation failed|validation skipped'
names+='|net|ro_events|ro_tty|ro_cache|ro_root|ro_code|ro_tests|ro_config|rw_derived|uid|caps|nnp'
LC_ALL=C grep -aE "^($names): [0-9]+$" "$log" || true
echo "exit: $rc"
case $rc in
  0) ;;
  124) echo "analysis_run: timed out after ${HP_TIMEOUT:-1800} s" >&2 ;;
  125) echo "analysis_run: docker run failed, see data/derived.log" >&2 ;;
  126|127) echo "analysis_run: command not runnable, see data/derived.log" >&2 ;;
  137) echo "analysis_run: killed (memory limit or timeout -k)" >&2 ;;
  *) echo "analysis_run: failed, see data/derived.log" >&2 ;;
esac
[[ $rc == 0 ]] || echo "analysis_run: outputs in data/derived/ are not valid" >&2
exit "$rc"
