#!/bin/sh
# run-hook.sh <hook.py> <closed|open> — find a working Python 3 and run a hook.
#
# hooks.json used to call `python3` directly. That name is not reliable:
#
#   - On Windows, `python3` is usually the Microsoft Store "app execution
#     alias": a stub that prints "Python was not found" and exits 49, even when
#     a real Python is installed as `python` or `py`.
#   - Claude Code treats any hook exit other than 0 or 2 as a NON-blocking
#     error. A guard whose interpreter is missing therefore makes no decision,
#     and the tool call goes through: the harness fails open, silently.
#
# So this tries python3, python and `py -3` in turn, and takes the first one
# that actually runs Python 3 (a stub is on PATH, but fails the probe). If none
# does, <mode> decides what happens:
#
#   closed  exit 2 — Claude Code blocks the tool call and shows our message.
#           For the PreToolUse guards: with no guard running, "allow" is the
#           unsafe answer.
#   open    exit 0 after a warning on stderr. For the Stop hook, where exit 2
#           would refuse to let the session ever finish.
#
# Only a missing interpreter is handled here. What the hook itself does with
# odd input (it stays neutral on unparseable payloads) is unchanged.
#
# POSIX sh and builtins only: no dirname, no bash-isms. PATH may hold nothing
# but the interpreter candidates, and Windows runs this under Git Bash's sh.

script=$1
mode=$2

# The directory this file is in: everything before the last `/` or `\`.
# hooks.json writes "${CLAUDE_PLUGIN_ROOT}/hooks/run-hook.sh", whose
# CLAUDE_PLUGIN_ROOT is a backslash path on Windows; a caller may also pass
# a plain C:\...\run-hook.sh. (A bracket pattern like [/\\] is not portable:
# bash and dash both fail to match the backslash in it. A quoted variable in
# the pattern is literal everywhere.)
bs='\'
by_slash=${0%/*}
by_backslash=${0%"$bs"*}
if [ "$by_slash" = "$0" ]; then
  here=$by_backslash
elif [ "$by_backslash" = "$0" ] || [ ${#by_slash} -gt ${#by_backslash} ]; then
  here=$by_slash
else
  here=$by_backslash
fi
[ "$here" != "$0" ] || here=.

fail() {
  if [ "$mode" = open ]; then
    printf 'bypass-safety-harness: %s\n' "$1" >&2
    exit 0
  fi
  printf 'BLOCKED by bypass-safety-harness: %s The safety hooks cannot run, so this tool call is refused rather than allowed unchecked.\n' "$1" >&2
  exit 2
}

case $mode in
  closed|open) ;;
  *) mode=closed; fail "run-hook.sh was called without a closed/open mode." ;;
esac
[ -f "$here/$script" ] || fail "hook script $here/$script is missing."

# The probe reads no stdin (</dev/null), so the hook still gets the payload.
probe='import sys; sys.exit(0 if sys.version_info[0] >= 3 else 1)'

if python3 -c "$probe" </dev/null >/dev/null 2>&1; then
  exec python3 "$here/$script"
fi
if python -c "$probe" </dev/null >/dev/null 2>&1; then
  exec python "$here/$script"
fi
if py -3 -c "$probe" </dev/null >/dev/null 2>&1; then
  exec py -3 "$here/$script"
fi

fail "no working Python 3 found (tried python3, python, py -3). Install Python 3, or on Windows turn off the python3 App Execution Alias stub."
