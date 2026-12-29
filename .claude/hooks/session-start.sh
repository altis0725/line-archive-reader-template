#!/usr/bin/env bash
# SessionStart hook: make sure the LINE archive reader's only dependency
# (cryptography, pinned in requirements.txt) is importable in Claude Code cloud
# sessions. Never blocks the session: every path exits 0. Prints no secrets.
# On failure the one-line notice goes to stdout (added to the model's context by
# SessionStart hooks) and to stderr (shown to the user).
#
# Safety properties:
# * Both the import check and pip run with a scrubbed environment (`env -i` plus an
#   allowlist), so LINE_ARCHIVE_KEY_JSON and other secrets never reach pip or any
#   package code. pip also gets --isolated (ignores pip config/PIP_* variables) and
#   --only-binary :all: (no source builds, so no package build code runs).
# * Both commands are time-limited. On timeout the whole process group of the
#   command is sent TERM, then KILL after a short grace period. Limits: a process
#   that moves itself to another process group or session escapes the group kill.
set -u

[ "${CLAUDE_CODE_REMOTE:-}" = "true" ] || exit 0

notice() {
  local message="LINE archive reader: its dependency (cryptography) could not be installed, so saved LINE data cannot be decrypted in this session."
  echo "$message"
  echo "$message" >&2
}

command -v python3 >/dev/null 2>&1 || { notice; exit 0; }
command -v env >/dev/null 2>&1 || { notice; exit 0; }

project_dir="${CLAUDE_PROJECT_DIR:-}"
if [ -z "$project_dir" ]; then
  project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." 2>/dev/null && pwd)" || project_dir=""
fi
requirements="$project_dir/.claude/skills/line-github-reader/requirements.txt"

# Allowlisted environment for child processes. PIP_* and secrets are deliberately absent.
safe_env=("PATH=${PATH:-/usr/bin:/bin}")
for name in HOME LANG LC_ALL TMPDIR HTTP_PROXY HTTPS_PROXY NO_PROXY http_proxy https_proxy no_proxy SSL_CERT_FILE REQUESTS_CA_BUNDLE; do
  if [ -n "${!name+x}" ]; then
    safe_env+=("$name=${!name}")
  fi
done

# Run a command, discarding its output, with a time limit. The command starts as the
# leader of its own process group (job control); on timeout the group gets TERM, then
# KILL one second later. After the command ends, any leftover group member is killed.
run_bounded() {
  local seconds="$1" pid watcher rc
  shift
  set -m
  "$@" >/dev/null 2>&1 &
  pid=$!
  set +m
  (
    sleeper=""
    trap 'kill "$sleeper" 2>/dev/null; exit 0' TERM
    sleep "$seconds" &
    sleeper=$!
    wait "$sleeper"
    kill -TERM -- "-$pid" 2>/dev/null || kill -TERM "$pid" 2>/dev/null
    sleep 1 &
    sleeper=$!
    wait "$sleeper"
    kill -KILL -- "-$pid" 2>/dev/null || kill -KILL "$pid" 2>/dev/null
  ) >/dev/null 2>&1 &
  watcher=$!
  wait "$pid" 2>/dev/null
  rc=$?
  kill -KILL -- "-$pid" 2>/dev/null
  kill "$watcher" 2>/dev/null
  wait "$watcher" 2>/dev/null
  return "$rc"
}

limit_value() {
  local value="$1" default="$2"
  case "$value" in ''|*[!0-9]*) value="$default" ;; esac
  [ "$value" -ge 1 ] 2>/dev/null || value="$default"
  echo "$value"
}
check_limit="$(limit_value "${LINE_HOOK_CHECK_TIMEOUT_SECONDS:-20}" 20)"
pip_limit="$(limit_value "${LINE_HOOK_PIP_TIMEOUT_SECONDS:-90}" 90)"

dependency_ok() {
  run_bounded "$check_limit" env -i "${safe_env[@]}" python3 -c 'import sys
try:
    import cryptography
    major = int(cryptography.__version__.split(".")[0])
except Exception:
    sys.exit(1)
sys.exit(0 if 46 <= major < 47 else 1)'
}

dependency_ok && exit 0
[ -f "$requirements" ] || { notice; exit 0; }

run_bounded "$pip_limit" env -i "${safe_env[@]}" python3 -m pip install --quiet --disable-pip-version-check \
  --isolated --only-binary :all: -r "$requirements"

dependency_ok || notice
exit 0
