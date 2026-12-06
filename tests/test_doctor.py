#!/usr/bin/env python3
"""Tests for bin/doctor.py, the checks behind `claudex --doctor`.

The doctor exists because the harness once failed silently (Windows' python3
stub made every guard a no-op), so the checks that matter most are the ones
that must FAIL: a guard that lets the sentinel through, a plugin that is
missing or disabled, a platform with no sandbox. Each check takes its outside
world (OS name, PATH lookup, subprocess runner) as a parameter, so these run
the same on any CI machine.
"""
import importlib.util
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from types import SimpleNamespace

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_spec = importlib.util.spec_from_file_location(
    "doctor", os.path.join(REPO_ROOT, "bin", "doctor.py"))
doctor = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(doctor)

HAVE_SH = shutil.which("sh") is not None


def which_only(*present):
    return lambda name: "/usr/bin/" + name if name in present else None


class TestPlatform(unittest.TestCase):
    def test_linux_with_bubblewrap_and_socat_passes(self):
        status, _ = doctor.check_platform("Linux", which_only("bwrap", "socat"), "Linux 6.8")
        self.assertEqual(status, doctor.PASS)

    def test_linux_missing_socat_fails_and_names_it(self):
        status, msg = doctor.check_platform("Linux", which_only("bwrap"), "Linux 6.8")
        self.assertEqual(status, doctor.FAIL)
        self.assertIn("socat", msg)

    def test_wsl1_fails_even_with_dependencies(self):
        v = "Linux version 4.4.0-19041-Microsoft (Microsoft@Microsoft.com)"
        status, msg = doctor.check_platform("Linux", which_only("bwrap", "socat"), v)
        self.assertEqual(status, doctor.FAIL)
        self.assertIn("WSL1", msg)

    def test_wsl2_passes(self):
        v = "Linux version 6.6.87.2-microsoft-standard-WSL2"
        status, _ = doctor.check_platform("Linux", which_only("bwrap", "socat"), v)
        self.assertEqual(status, doctor.PASS)

    def test_native_windows_fails_and_points_at_wsl2(self):
        for system in ("MINGW64_NT-10.0-26300", "MSYS_NT-10.0", "CYGWIN_NT-10.0", "Windows"):
            status, msg = doctor.check_platform(system, which_only(), "")
            self.assertEqual(status, doctor.FAIL, system)
            self.assertIn("WSL2", msg)

    def test_macos_with_sandbox_exec_passes(self):
        status, _ = doctor.check_platform("Darwin", which_only("sandbox-exec"), "")
        self.assertEqual(status, doctor.PASS)


class TestPolicy(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="doctor-policy-")
        self.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)

    def test_all_present_passes(self):
        for f in doctor.POLICY_FILES:
            open(os.path.join(self.dir, f), "w").close()
        self.assertEqual(doctor.check_policy(self.dir)[0], doctor.PASS)

    def test_missing_file_fails_and_names_it(self):
        open(os.path.join(self.dir, "sandbox.base.json"), "w").close()
        status, msg = doctor.check_policy(self.dir)
        self.assertEqual(status, doctor.FAIL)
        self.assertIn("sandbox.strict.json", msg)


class TestFindPlugin(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="doctor-plugin-")
        self.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)

    def listing(self, entries, returncode=0):
        out = entries if isinstance(entries, str) else json.dumps(entries)
        return lambda *a, **k: SimpleNamespace(stdout=out, stderr="", returncode=returncode)

    def entry(self, **over):
        e = {"id": doctor.PLUGIN_ID, "enabled": True, "readFromFolder": self.dir}
        e.update(over)
        return e

    def test_enabled_pinned_copy_passes(self):
        (status, _), root = doctor.find_plugin("claude", self.listing([self.entry()]))
        self.assertEqual((status, root), (doctor.PASS, self.dir))

    def test_not_installed_fails(self):
        (status, _), root = doctor.find_plugin("claude", self.listing([{"id": "other@x"}]))
        self.assertEqual((status, root), (doctor.FAIL, None))

    def test_disabled_fails(self):
        (status, msg), _ = doctor.find_plugin(
            "claude", self.listing([self.entry(enabled=False)]))
        self.assertEqual(status, doctor.FAIL)
        self.assertIn("disabled", msg)

    def test_git_checkout_warns(self):
        os.makedirs(os.path.join(self.dir, ".git"))
        (status, msg), root = doctor.find_plugin("claude", self.listing([self.entry()]))
        self.assertEqual((status, root), (doctor.WARN, self.dir))
        self.assertIn("branch", msg)

    def test_falls_back_to_install_path(self):
        e = self.entry()
        del e["readFromFolder"]
        e["installPath"] = self.dir
        _, root = doctor.find_plugin("claude", self.listing([e]))
        self.assertEqual(root, self.dir)

    def test_unparseable_listing_fails(self):
        (status, _), root = doctor.find_plugin("claude", self.listing("not json", 1))
        self.assertEqual((status, root), (doctor.FAIL, None))


@unittest.skipUnless(HAVE_SH, "needs a POSIX sh on PATH")
class TestHooks(unittest.TestCase):
    """check_hooks against real and deliberately broken plugin folders."""

    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="doctor-hooks-")
        self.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)

    def fake_root(self, guard_body):
        """A plugin folder with the real launcher and a stand-in guard."""
        hooks = os.path.join(self.dir, "hooks")
        os.makedirs(hooks)
        shutil.copy(os.path.join(REPO_ROOT, "hooks", "run-hook.sh"), hooks)
        with open(os.path.join(hooks, "guard-bash.py"), "w") as f:
            f.write(guard_body)
        return self.dir

    def test_the_real_guard_passes(self):
        status, msg = doctor.check_hooks(REPO_ROOT)
        self.assertEqual(status, doctor.PASS, msg)

    def test_a_guard_that_allows_everything_fails(self):
        # What the Windows bug looked like from outside: no decision at all.
        root = self.fake_root("import sys; sys.stdin.read()\n")
        status, msg = doctor.check_hooks(root)
        self.assertEqual(status, doctor.FAIL)
        self.assertIn("did NOT deny", msg)

    def test_a_guard_that_denies_everything_fails(self):
        root = self.fake_root(
            "import json, sys; sys.stdin.read(); print(json.dumps({'hookSpecificOutput':"
            " {'permissionDecision': 'deny', 'permissionDecisionReason': 'no'}}))\n")
        status, msg = doctor.check_hooks(root)
        self.assertEqual(status, doctor.FAIL)
        self.assertIn("harmless", msg)

    def test_a_crashing_guard_fails(self):
        root = self.fake_root("raise SystemExit(3)\n")
        self.assertEqual(doctor.check_hooks(root)[0], doctor.FAIL)

    def test_a_plugin_without_the_launcher_fails(self):
        os.makedirs(os.path.join(self.dir, "hooks"))
        status, msg = doctor.check_hooks(self.dir)
        self.assertEqual(status, doctor.FAIL)
        self.assertIn("run-hook.sh", msg)

    def test_no_python_for_the_launcher_fails(self):
        # The launcher blocks (exit 2) when it finds no Python. The doctor must
        # report that as broken, not mistake the block for a working deny.
        root = self.fake_root("")
        env = dict(os.environ, PATH=tempfile.mkdtemp(prefix="doctor-emptypath-"))

        def run_without_python(args, **kw):
            return subprocess.run(args, env=env, **kw)
        status, msg = doctor.check_hooks(root, run_without_python)
        self.assertEqual(status, doctor.FAIL)
        self.assertIn("no working Python 3", msg)

    def test_no_root_fails(self):
        self.assertEqual(doctor.check_hooks(None)[0], doctor.FAIL)


if __name__ == "__main__":
    unittest.main()
