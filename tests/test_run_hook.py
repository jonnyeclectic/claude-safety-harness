#!/usr/bin/env python3
"""Tests for hooks/run-hook.sh, the interpreter launcher hooks.json goes through.

hooks.json used to run `python3 guard-bash.py` directly. On Windows `python3` is
usually the Microsoft Store stub, which exits 49 without running anything, and
Claude Code reads any exit other than 0/2 as a non-blocking error: the guard
made no decision and every tool call went through. These tests pin down that
the launcher skips such a stub, finds a real Python under the other usual
names, and -- when there is none -- blocks the PreToolUse guards (exit 2)
instead of letting them fail open.

Each test runs the launcher with PATH holding ONLY a directory of fake
interpreters, so which names "exist" is fully controlled.
"""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HOOKS = os.path.join(REPO_ROOT, "hooks")
LAUNCHER = os.path.join(HOOKS, "run-hook.sh")
SH = shutil.which("sh")

RM_ROOT = {"tool_name": "Bash", "tool_input": {"command": "rm -rf /"},
           "cwd": REPO_ROOT}

# Real Python, under a fake name. Quoted for sh; sys.executable may hold spaces.
REAL = '#!/bin/sh\nexec "%s" "$@"\n' % sys.executable.replace("\\", "/")
# What the Windows Store alias does when no Store Python is installed.
STORE_STUB = ("#!/bin/sh\necho 'Python was not found; run without arguments to "
              "install from the Microsoft Store' >&2\nexit 49\n")
# The `py` launcher: only answers to -3 here, as a real Python 3.
PY_LAUNCHER = ('#!/bin/sh\n[ "$1" = -3 ] || exit 1\nshift\nexec "%s" "$@"\n'
               % sys.executable.replace("\\", "/"))


@unittest.skipIf(SH is None, "needs a POSIX sh on PATH")
class LauncherCase(unittest.TestCase):
    def setUp(self):
        self.bin = tempfile.mkdtemp(prefix="harness-fakebin-")
        self.addCleanup(shutil.rmtree, self.bin, ignore_errors=True)

    def fake(self, name, body):
        path = os.path.join(self.bin, name)
        with open(path, "w", newline="\n") as f:
            f.write(body)
        os.chmod(path, 0o755)

    def launch(self, script, mode, payload=RM_ROOT):
        env = dict(os.environ)
        env["PATH"] = self.bin
        args = [SH, LAUNCHER] + [a for a in (script, mode) if a is not None]
        return subprocess.run(args, input=json.dumps(payload),
                              capture_output=True, text=True, env=env)

    def assertDenied(self, proc):
        self.assertEqual(proc.returncode, 0, proc.stderr)
        decision = json.loads(proc.stdout)["hookSpecificOutput"]
        self.assertEqual(decision["permissionDecision"], "deny")


class TestInterpreterChoice(LauncherCase):
    def test_python3_runs_the_hook_with_the_payload(self):
        # The deny proves the hook ran AND got the payload on stdin: the
        # interpreter probe must not have eaten it.
        self.fake("python3", REAL)
        self.assertDenied(self.launch("guard-bash.py", "closed"))

    def test_store_stub_python3_falls_through_to_python(self):
        self.fake("python3", STORE_STUB)
        self.fake("python", REAL)
        self.assertDenied(self.launch("guard-bash.py", "closed"))

    def test_falls_through_to_py_launcher(self):
        self.fake("python3", STORE_STUB)
        self.fake("py", PY_LAUNCHER)
        self.assertDenied(self.launch("guard-bash.py", "closed"))

    def test_allowed_command_stays_silent(self):
        self.fake("python", REAL)
        proc = self.launch("guard-bash.py", "closed",
                           {"tool_name": "Bash", "tool_input": {"command": "ls"},
                            "cwd": REPO_ROOT})
        self.assertEqual((proc.returncode, proc.stdout.strip()), (0, ""),
                         proc.stderr)


class TestNoInterpreter(LauncherCase):
    def test_closed_mode_blocks(self):
        self.fake("python3", STORE_STUB)
        proc = self.launch("guard-bash.py", "closed")
        self.assertEqual(proc.returncode, 2)
        self.assertIn("no working Python 3", proc.stderr)
        self.assertEqual(proc.stdout, "")

    def test_open_mode_warns_and_lets_the_session_stop(self):
        proc = self.launch("nudge-tests.py", "open", {})
        self.assertEqual(proc.returncode, 0)
        self.assertIn("no working Python 3", proc.stderr)

    def test_missing_mode_blocks(self):
        self.fake("python", REAL)
        self.assertEqual(self.launch("guard-bash.py", None).returncode, 2)

    def test_missing_script_blocks(self):
        self.fake("python", REAL)
        self.assertEqual(self.launch("no-such-hook.py", "closed").returncode, 2)


class TestHooksJsonWiring(unittest.TestCase):
    """Every hook goes through the launcher, with the right failure mode."""

    COMMAND = re.compile(
        r'^sh "\$\{CLAUDE_PLUGIN_ROOT\}/hooks/run-hook\.sh" (\S+\.py) (closed|open)$')

    def commands(self):
        with open(os.path.join(HOOKS, "hooks.json")) as f:
            cfg = json.load(f)["hooks"]
        for event, groups in cfg.items():
            for group in groups:
                for hook in group["hooks"]:
                    yield event, hook["command"]

    def test_every_hook_uses_the_launcher(self):
        seen = list(self.commands())
        self.assertTrue(seen)
        for event, command in seen:
            m = self.COMMAND.match(command)
            self.assertIsNotNone(m, "%s hook bypasses run-hook.sh: %s"
                                 % (event, command))
            self.assertTrue(os.path.isfile(os.path.join(HOOKS, m.group(1))),
                            command)
            # A guard that can't run must block; a Stop hook that blocked
            # would keep the session from ever finishing.
            want = "open" if event == "Stop" else "closed"
            self.assertEqual(m.group(2), want, command)

    def test_launcher_has_lf_line_endings(self):
        # sh chokes on CRLF; .gitattributes keeps Windows checkouts LF.
        with open(LAUNCHER, "rb") as f:
            self.assertNotIn(b"\r", f.read())


if __name__ == "__main__":
    unittest.main()
