#!/usr/bin/env bash
# install.sh — set up the claude-safety-harness for global use.
#
#   ./install.sh                       install the plugin (hooks), the `claudex`
#                                      launcher, and the sandbox policy files.
#   sudo ./install.sh --managed-allowlist
#                                      (optional) install a GLOBAL hard network
#                                      allow-list via OS managed settings.
#
# Idempotent and non-destructive: it never rewrites your ~/.claude/settings.json
# (the sandbox is applied per-launch by `claudex` via --settings).
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CLAUDE_DIR="$HOME/.claude"
HARNESS_DIR="$CLAUDE_DIR/harness"
PLUGIN_DIR="$HARNESS_DIR/plugin"
BIN_DIR="$HOME/.local/bin"
MARKETPLACE="claude-safety-harness"
PLUGIN="bypass-safety-harness"

info() { printf '  %s\n' "$*"; }
ok()   { printf '\033[32m✓\033[0m %s\n' "$*"; }
warn() { printf '\033[33m!\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[31m✗\033[0m %s\n' "$*" >&2; exit 1; }

# ---------------------------------------------------------------------------
# Optional: install the global managed allow-list (needs root; see template).
# ---------------------------------------------------------------------------
# The directory Claude Code reads file-based managed settings from.
# CLAUDEX_MANAGED_SETTINGS_DIR replaces it, which is how the tests exercise
# this path without root or a real /Library write; a replaced directory needs
# no sudo, since it is somewhere the caller can already write.
managed_settings_dir() {
  if [ -n "${CLAUDEX_MANAGED_SETTINGS_DIR:-}" ]; then
    printf '%s\n' "$CLAUDEX_MANAGED_SETTINGS_DIR"
    return 0
  fi
  [ "$(id -u)" -eq 0 ] || die "--managed-allowlist must be run with sudo."
  case "$(uname -s)" in
    Darwin) printf '%s\n' "/Library/Application Support/ClaudeCode" ;;
    Linux)  printf '%s\n' "/etc/claude-code" ;;
    *)      die "Unsupported OS for managed settings: $(uname -s)" ;;
  esac
}

install_managed_allowlist() {
  local src="$REPO_DIR/settings/managed-network-allowlist.json" dest
  dest="$(managed_settings_dir)/managed-settings.json"
  if [ -e "$dest" ]; then
    die "$dest already exists. Merge the network block from
       $src by hand so existing managed policy isn't clobbered."
  fi
  mkdir -p "$(dirname "$dest")"
  cp "$src" "$dest"
  ok "Installed global managed allow-list → $dest"
  warn "This restricts EVERY claude session (plain claude + base claudex too),"
  warn "not just 'claudex --strict'. Remove the file to undo."
  warn "On macOS it also stops sandboxed commands binding local ports (dev servers,"
  warn "Playwright, jest --watch), so nothing reaches localhost around the allow-list."
}

if [ "${1:-}" = "--managed-allowlist" ]; then
  install_managed_allowlist
  exit 0
fi

# ---------------------------------------------------------------------------
# 1. Preflight
# ---------------------------------------------------------------------------
command -v claude  >/dev/null 2>&1 || die "'claude' is not on PATH."
command -v python3 >/dev/null 2>&1 || die "'python3' is not on PATH."
case "$(uname -s)" in
  Darwin) ok "macOS detected — Seatbelt sandbox is built in." ;;
  Linux)  warn "Linux: the sandbox needs bubblewrap + socat → sudo apt-get install bubblewrap socat" ;;
  MINGW*|MSYS*|CYGWIN*)
          warn "Native Windows: installing the plugin hooks only. Claude Code has no sandbox here,"
          warn "so claudex won't run; for the full harness, install inside WSL2." ;;
  *)      warn "Unrecognized OS $(uname -s); the OS sandbox may be unavailable." ;;
esac

# Fail fast if ~/.claude isn't writable. The usual cause is running install.sh
# from inside a sandboxed `claudex` session -- a Bash tool call, or a nested
# claudex -- where writes to ~/.claude are kernel-denied; otherwise this
# surfaces much later as a cryptic `cp: Operation not permitted` after the
# plugin step has already half-run. (Commands typed at the `!` prompt are NOT
# sandboxed as of Claude Code 2.1.260, so those are not the cause.)
mkdir -p "$CLAUDE_DIR" 2>/dev/null || true
_probe="$CLAUDE_DIR/.harness-install-probe.$$"
if ! touch "$_probe" 2>/dev/null; then
  die "Cannot write to $CLAUDE_DIR — install.sh looks like it is running inside a
       sandboxed claudex session (a Bash tool call, or a nested claudex). Run it
       from a normal terminal."
fi
rm -f "$_probe"

# ---------------------------------------------------------------------------
# 2. Plugin (hooks) at user scope, from a pinned copy of this clone
# ---------------------------------------------------------------------------
# Claude Code reads a folder marketplace's plugin straight from that folder,
# live, on every hook call. Registering this clone would make the guards
# whatever branch or half-finished edit is checked out here -- switch to an
# old branch and every session runs that branch's hooks. So the plugin is
# copied to $PLUGIN_DIR, and only re-running install.sh changes it. It also
# sits outside any project, where a claudex session's bash subprocesses are
# kernel-denied writes. (The built-in Edit/Write tools are not sandboxed;
# only guard-paths' out-of-workdir gate, off by default, asks about those.)
#
# Staged then swapped in with two renames, so a running session never sees
# the folder half-copied.
mkdir -p "$HARNESS_DIR"
stage="$HARNESS_DIR/.plugin.new.$$"
old="$HARNESS_DIR/.plugin.old.$$"
rm -rf "$stage" "$old"
mkdir -p "$stage"
cp -R "$REPO_DIR/.claude-plugin" "$REPO_DIR/hooks" "$REPO_DIR/bin" "$stage/"
cp "$REPO_DIR/LICENSE" "$stage/"
find "$stage" -name __pycache__ -type d -prune -exec rm -rf {} +
if [ -e "$PLUGIN_DIR" ]; then mv "$PLUGIN_DIR" "$old"; fi
mv "$stage" "$PLUGIN_DIR"
rm -rf "$old"
ok "Plugin copied → $PLUGIN_DIR (re-run install.sh to update it)."

info "Registering marketplace + installing/updating plugin (user scope)…"
# `add` registers the marketplace on first run. On later runs it re-points a
# marketplace of the same name at this folder (an older install pointed it at
# the clone itself), and installed plugins follow without a reinstall. We
# also `update` to re-read the manifest from source. Without that refresh a
# bumped plugin version is never seen and `install` treats the stale cached
# version as already satisfied (leaving your hooks out of date).
claude plugin marketplace add    "$PLUGIN_DIR" --scope user >/dev/null 2>&1 || true
claude plugin marketplace update "$MARKETPLACE"             >/dev/null 2>&1 || true
if claude plugin install "$PLUGIN@$MARKETPLACE" --scope user >/dev/null 2>&1; then
  ok "Plugin '$PLUGIN' installed."
elif claude plugin update "$PLUGIN" >/dev/null 2>&1; then
  ok "Plugin '$PLUGIN' updated to the latest version."
else
  warn "Plugin install/update returned nonzero — check: claude plugin list"
fi

# ---------------------------------------------------------------------------
# 3. Sandbox policy files + compose helper → ~/.claude/harness/
# ---------------------------------------------------------------------------
mkdir -p "$HARNESS_DIR"
cp "$REPO_DIR/settings/sandbox.base.json"   "$HARNESS_DIR/"
cp "$REPO_DIR/settings/sandbox.strict.json" "$HARNESS_DIR/"
cp "$REPO_DIR/bin/compose-settings.py"      "$HARNESS_DIR/"
cp "$REPO_DIR/bin/doctor.py"                "$HARNESS_DIR/"
chmod +x "$HARNESS_DIR/compose-settings.py" "$HARNESS_DIR/doctor.py"
ok "Policy files → $HARNESS_DIR/ (edit these to tune the sandbox; no reinstall needed)."

# ---------------------------------------------------------------------------
# 4. Launcher → ~/.local/bin/claudex
# ---------------------------------------------------------------------------
mkdir -p "$BIN_DIR"
cp "$REPO_DIR/bin/claudex" "$BIN_DIR/claudex"
chmod +x "$BIN_DIR/claudex"
ok "Launcher → $BIN_DIR/claudex"
# `gh` cannot make HTTPS requests inside the sandbox (Go's TLS verifier needs
# trustd over XPC, which Seatbelt denies), so ship a curl-based stand-in.
cp "$REPO_DIR/bin/ghapi" "$BIN_DIR/ghapi"
chmod +x "$BIN_DIR/ghapi"
ok "GitHub API client → $BIN_DIR/ghapi (use instead of 'gh api' in a sandbox)"
case ":$PATH:" in
  *":$BIN_DIR:"*) : ;;
  *) warn "$BIN_DIR is not on your PATH — add it, e.g.: echo 'export PATH=\"\$HOME/.local/bin:\$PATH\"' >> ~/.zshrc" ;;
esac

# ---------------------------------------------------------------------------
# 5. Seed the trusted-roots file (only if absent)
# ---------------------------------------------------------------------------
if [ ! -f "$CLAUDE_DIR/harness-trusted-roots.txt" ]; then
  cp "$REPO_DIR/harness-trusted-roots.example.txt" "$CLAUDE_DIR/harness-trusted-roots.txt"
  ok "Seeded $CLAUDE_DIR/harness-trusted-roots.txt (list sibling repos to allow writes to)."
else
  info "Kept existing $CLAUDE_DIR/harness-trusted-roots.txt"
fi

cat <<EOF

Done. Start a NEW claude session so the plugin hooks load (verify with /hooks).

  claudex            sandboxed bypass here — writes limited to project + temp
  claudex --strict   + no subprocess network, secret files/env hidden
  claudex --doctor   check the sandbox, plugin and guards are really working

Optional global hard allow-list (affects ALL claude sessions):
  sudo $REPO_DIR/install.sh --managed-allowlist

Uninstall:  $REPO_DIR/uninstall.sh
EOF
