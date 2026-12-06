#!/usr/bin/env python3
"""claudex --doctor: check that every layer of the harness is really working.

Usage: doctor.py <harness_dir>

The harness has failed *silently* before: on Windows the plugin hooks ran
`python3`, which was the Microsoft Store stub, and Claude Code took the stub's
exit 49 as a non-blocking error -- every guarded call went through, and
nothing on screen said so. Each check here asks the question that would have
caught that, against what Claude Code will actually load, not against this
repo:

  platform   the OS sandbox can run here (Seatbelt; bubblewrap + socat; not
             WSL1; not native Windows)
  policy     the sandbox policy files claudex composes are installed
  claude     the CLI is on PATH
  plugin     the hooks plugin is installed and enabled, and where Claude Code
             reads it from (a git checkout means your guards follow whatever
             branch is checked out there)
  hooks      a harmless sentinel, `: rm -rf /`, sent through the plugin's own
             launcher comes back DENIED, and a plain `echo` comes back allowed.
             `:` is the shell's no-op, so the sentinel is safe even if a
             broken guard let it through -- and the doctor never runs it.

Prints one line per check and exits 1 if any check FAILs (WARN does not).
The account is whatever CLAUDE_CONFIG_DIR claudex settled on, so
`claudex --account claude-work --doctor` checks that account's plugin.
"""
import json
import os
import platform
import shutil
import subprocess
import sys

PLUGIN_ID = "bypass-safety-harness@claude-safety-harness"
POLICY_FILES = ("sandbox.base.json", "sandbox.strict.json", "compose-settings.py")
SENTINEL = ": rm -rf /"
CONTROL = "echo claudex-doctor"

PASS, WARN, FAIL = "PASS", "WARN", "FAIL"


def check_platform(system=None, which=shutil.which, proc_version=None):
    """(status, message) for whether Claude Code's OS sandbox can run here."""
    system = system or platform.system()
    if system == "Darwin":
        if which("sandbox-exec") or os.path.exists("/usr/bin/sandbox-exec"):
            return PASS, "macOS: Seatbelt (sandbox-exec) available"
        return FAIL, "macOS but sandbox-exec not found"
    if system == "Linux":
        if proc_version is None:
            try:
                with open("/proc/version", encoding="utf-8") as fh:
                    proc_version = fh.read()
            except OSError:
                proc_version = ""
        # WSL1 reports "...-Microsoft"; WSL2 kernels say "microsoft-standard-WSL2".
        if "Microsoft" in proc_version and "WSL2" not in proc_version:
            return FAIL, ("WSL1 detected: it has no sandbox. Convert the distro: "
                          "wsl --set-version <distro> 2")
        missing = [b for b in ("bwrap", "socat") if not which(b)]
        if missing:
            return FAIL, ("Linux: missing %s -> sudo apt-get install bubblewrap socat"
                          % " and ".join(missing))
        return PASS, "Linux: bubblewrap + socat available"
    if system.startswith(("MINGW", "MSYS", "CYGWIN")) or system == "Windows":
        return FAIL, ("native Windows: Claude Code has no sandbox here. "
                      "Run claudex inside WSL2.")
    return FAIL, "unrecognised OS %r: the sandbox may be unavailable" % system


def check_policy(harness_dir):
    missing = [f for f in POLICY_FILES
               if not os.path.isfile(os.path.join(harness_dir, f))]
    if missing:
        return FAIL, "missing %s in %s -> run ./install.sh" % (", ".join(missing),
                                                               harness_dir)
    return PASS, "policy files in %s" % harness_dir


def find_plugin(claude="claude", run=subprocess.run):
    """((status, message), plugin_root or None) from `claude plugin list --json`."""
    try:
        proc = run([claude, "plugin", "list", "--json"], capture_output=True,
                   text=True, timeout=60, stdin=subprocess.DEVNULL)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return (FAIL, "`claude plugin list --json` failed: %s" % exc), None
    try:
        plugins = json.loads(proc.stdout)
    except ValueError:
        return (FAIL, "`claude plugin list --json` gave no JSON (exit %d): %s"
                % (proc.returncode, (proc.stderr or proc.stdout).strip()[:200])), None
    entry = next((p for p in plugins
                  if isinstance(p, dict) and p.get("id") == PLUGIN_ID), None)
    if entry is None:
        return (FAIL, "%s is not installed -> run ./install.sh" % PLUGIN_ID), None
    root = entry.get("readFromFolder") or entry.get("installPath")
    if not entry.get("enabled"):
        return (FAIL, "%s is installed but disabled -> claude plugin enable %s"
                % (PLUGIN_ID, PLUGIN_ID)), root
    if root and os.path.exists(os.path.join(root, ".git")):
        return (WARN, "loaded from a git checkout, %s: your guards change with "
                "whatever branch is checked out there. Run ./install.sh to pin a "
                "copy." % root), root
    return (PASS, "enabled, loaded from %s" % root), root


def run_guard(root, command, run=subprocess.run):
    """The guard's verdict on `command` via the plugin's launcher:
    ("deny"|"ask"|"allow", detail) or ("error", detail)."""
    launcher = os.path.join(root, "hooks", "run-hook.sh")
    if not os.path.isfile(launcher):
        return "error", ("%s is missing: this plugin predates the interpreter "
                         "launcher -> run ./install.sh" % launcher)
    sh = shutil.which("sh") or "sh"
    payload = json.dumps({"tool_name": "Bash", "tool_input": {"command": command},
                          "cwd": os.getcwd()})
    try:
        proc = run([sh, launcher, "guard-bash.py", "closed"], input=payload,
                   capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return "error", "could not run the hook: %s" % exc
    if proc.returncode == 2:
        # The launcher's fail-closed path: Claude Code would block, but only
        # because the guard could not run at all.
        return "error", proc.stderr.strip()
    if proc.returncode != 0:
        return "error", "hook exited %d: %s" % (proc.returncode, proc.stderr.strip())
    out = proc.stdout.strip()
    if not out:
        return "allow", ""
    try:
        decision = json.loads(out)["hookSpecificOutput"]
        return decision["permissionDecision"], decision.get("permissionDecisionReason", "")
    except (ValueError, KeyError, TypeError):
        return "error", "unreadable hook output: %s" % out[:200]


def check_hooks(root, run=subprocess.run):
    if not root:
        return FAIL, "no plugin folder to test"
    verdict, detail = run_guard(root, SENTINEL, run)
    if verdict != "deny":
        return FAIL, ("guard did NOT deny the sentinel %r (got %s%s)"
                      % (SENTINEL, verdict, ": " + detail if detail else ""))
    verdict, detail = run_guard(root, CONTROL, run)
    if verdict != "allow":
        return FAIL, ("guard blocked a harmless %r (got %s%s)"
                      % (CONTROL, verdict, ": " + detail if detail else ""))
    return PASS, "guard denies %r and allows %r" % (SENTINEL, CONTROL)


def main(argv):
    if len(argv) != 2:
        sys.stderr.write("usage: doctor.py <harness_dir>\n")
        return 2
    harness_dir = argv[1]
    results = [("platform", check_platform()), ("policy", check_policy(harness_dir))]
    claude = shutil.which("claude")
    if claude:
        results.append(("claude", (PASS, claude)))
        plugin_result, root = find_plugin(claude)
        results.append(("plugin", plugin_result))
        results.append(("hooks", check_hooks(root)))
    else:
        results.append(("claude", (FAIL, "'claude' not found on PATH")))
    for name, (status, message) in results:
        print("%-4s  %-8s  %s" % (status, name, message))
    failed = [name for name, (status, _) in results if status == FAIL]
    if failed:
        print("claudex doctor: %d check(s) failed: %s" % (len(failed), ", ".join(failed)))
        return 1
    print("claudex doctor: all checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
