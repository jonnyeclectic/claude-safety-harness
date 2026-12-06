# Claude Code Safety Harness

Run [Claude Code](https://claude.com/claude-code) in **`--dangerously-skip-permissions`**
("bypass" / YOLO) mode with a real wall around your machine — writes confined to the
current project, secrets and the rest of `$HOME` out of reach — instead of trusting the
model not to wander.

Two parts that work together:

1. **`claudex`** — a launcher that starts `claude` in bypass mode wrapped in Claude Code's
   built-in **OS sandbox** (Apple Seatbelt on macOS, bubblewrap on Linux). This is the
   *hard* boundary: bash subprocess writes outside the project + temp are blocked **at the
   syscall level** — no dialog, no way for the model (or a prompt-injection) to talk its
   way past. `claudex --strict` also cuts subprocess network and hides your secrets.
2. **`bypass-safety-harness`** — a Claude Code **plugin** (three `PreToolUse`/`Stop` hooks)
   that adds the advisory layer: hard-deny catastrophic commands, prompt on out-of-project
   edits and gray-area ops, and nudge you to run tests before finishing.

## Why this design

Under `--dangerously-skip-permissions`, per-action prompts, allow-rules, and the
working-directory boundary are all gone. Only **three** guards still fire — and this
harness uses all three:

| Guard | Covers | In this harness |
|---|---|---|
| **OS sandbox** (kernel-enforced) | writes/reads/network of **all bash subprocesses** — even `python -c`, `sed -i`, `find -delete` | `claudex` (via `--settings`) |
| **`permissions.deny`** | the built-in **Read/Edit/Write** tools + recognized file commands | `claudex --strict` |
| **`PreToolUse` hooks** | anything, programmatically (deny / ask) | the plugin |

The sandbox covers the gap the hooks can't (arbitrary subprocesses); the hooks cover the
gap the sandbox can't (the built-in file tools aren't sandboxed). Belt and suspenders.

```
  claudex  ──►  claude --dangerously-skip-permissions --settings <sandbox> --add-dir <trusted>
                   │
                   ├─ OS sandbox        writes → project + temp (+ trusted roots)   [HARD WALL]
                   ├─ guard-bash.py     deny rm -rf / …  · ask sudo/force-push/rebase-on-protected
                   ├─ guard-paths.py    out-of-project Edit/Write gate (OFF by default)
                   └─ nudge-tests.py    "you edited code but didn't run tests"
```

## Install

Requires Claude Code and Python 3 on `PATH` as `python3`, `python` or `py` (macOS has
Seatbelt built in; on Linux `sudo apt-get install bubblewrap socat`).

```bash
git clone https://github.com/jonnyeclectic/claude-safety-harness
cd claude-safety-harness
./install.sh
```

`install.sh` is idempotent and **never edits your `~/.claude/settings.json`** (the sandbox
is applied per-launch by `claudex`). It:

- copies the plugin to `~/.claude/harness/plugin/` and installs it from there at **user
  scope**, so the hooks load in every session;
- copies the sandbox policy files + helpers to `~/.claude/harness/`;
- installs the `claudex` launcher to `~/.local/bin/`;
- seeds `~/.claude/harness-trusted-roots.txt`.

Start a **new** session afterwards so the hooks load (verify with `/hooks`), then check
everything end to end:

```bash
claudex --doctor    # sandbox deps, policy files, plugin enabled, guard really denies
```

The doctor sends a harmless sentinel, `: rm -rf /` (`:` is the shell's no-op), through
the hook Claude Code actually loads, and fails if it isn't denied. It exits nonzero on
any failure, so it also works as a CI or login check. Add `--account <name>` to check
another account.

**The plugin is a pinned copy, not your clone.** Claude Code reads a folder plugin live
on every hook call, so installing from the clone would make your guards whatever branch
happens to be checked out there. Changes in the clone reach your sessions only when you
re-run `./install.sh`. To try a branch's hooks without installing them, use
`claude --plugin-dir /path/to/clone` for that session. `claudex --doctor` warns if the
plugin is being read from a git checkout (older installs did this; re-run `./install.sh`
to switch).

### Windows

Claude Code's OS sandbox [doesn't run on native Windows](https://code.claude.com/docs/en/sandboxing),
so the hard wall needs **WSL2**: install a distro (`wsl --install -d Ubuntu`) and follow the
Linux steps inside it. WSL1 has no sandbox.

On native Windows (Git Bash) only the plugin hooks apply. `claudex` refuses to start there
and points you at WSL2; even past that check, the policy files set
`sandbox.failIfUnavailable`, so Claude Code exits instead of running bypass mode
unsandboxed. In WSL, `claudex --doctor` fails on WSL1 and on missing `bwrap`/`socat`. The hooks find Python as `python3`, `python` or `py -3` and skip the
Microsoft Store `python3` stub, which exits without running anything. If no Python 3 is found,
the guards **block** Bash and file-edit calls rather than let them through unchecked; the
test nudge only warns.

## Usage

```bash
cd ~/projects/my-app
claudex             # sandboxed bypass session, right here
claudex --strict    # + no subprocess network, secrets hidden
claudex --doctor    # check the sandbox, plugin and guards really work, then exit
claudex --account claude-personal   # run as the ~/.claude-personal account
claudex -p "…"      # any extra args pass straight through to `claude`
```

What each mode enforces (verified against Claude Code 2.1.274 on macOS, except where a
row says otherwise):

| | `claudex` | `claudex --strict` |
|---|---|---|
| Write outside project + temp | 🚫 blocked at syscall | 🚫 blocked at syscall |
| Write inside project / temp / trusted roots | ✅ allowed | ✅ allowed |
| Subprocess network (`curl`, `npm i`, `pip`, `git fetch`) | ✅ open (allow-listed hosts only with the [managed allow-list](#optional-a-true-global-network-allow-list)) | 🚫 blocked (`403` at the proxy) |
| Bind a local port (dev servers, Playwright, `jest --watch`) — macOS | ✅ allowed (off with the [managed allow-list](#optional-a-true-global-network-allow-list), per 2.1.274 source) | 🚫 blocked at syscall |
| Read `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.netrc`, … | ✅ readable | 🚫 blocked at syscall |
| Secret env vars (`GITHUB_TOKEN`, `AWS_*`, `*_API_KEY`) in subprocesses | visible | 🚫 scrubbed to empty |
| Built-in `Read`/`Edit` of the above secrets | (hook `ask` only) | 🚫 `permissions.deny` |
| Claude's own model API | ✅ | ✅ (unaffected by the subprocess network block) |

Use plain `claudex` for everyday work where the agent needs to install deps or hit APIs;
switch to `--strict` when you don't trust the task or the repo (untrusted PRs, random
`npm`-heavy code) and want it walled off from the network and your credentials.

## Accounts (`--account`)

Claude Code keeps each account's login, plugins and history in its own config dir,
chosen by `CLAUDE_CONFIG_DIR` (default `~/.claude`). `--account <name>` points the
session at `~/.<name>`, and combines freely with `--strict`:

```bash
claudex --account claude-personal   # CLAUDE_CONFIG_DIR=$HOME/.claude-personal
claudex --account claude            # default account: CLAUDE_CONFIG_DIR unset
```

The name must be `claude` or `claude-<name>`, and a named account's dir must already
exist with that exact spelling and case, so a typo fails at launch instead of starting a
fresh, logged-out config. Without
the flag, `claudex` uses whatever `CLAUDE_CONFIG_DIR` your shell exports. Either way it
prints the one in effect:

```
claudex: account → /Users/you/.claude-personal
claudex: account → /Users/you/.claude (default)
```

Switching is free: each account keeps its own stored login, so launching one never logs
the other out. Claude Code
[keys the macOS Keychain entry](https://code.claude.com/docs/en/authentication#credential-management)
(or `.credentials.json` on Linux) to the config dir, and the key is the **exact**
`CLAUDE_CONFIG_DIR` string; the default login is only used when the variable is *unset*.
`CLAUDE_CONFIG_DIR=~/.claude` looks like the default but is a separate, empty login
(`claude auth status` reports `loggedIn: false`), which is why `--account claude` unsets
it. The same goes for a trailing slash or a symlinked path: a named account must be
spelled the way it was when you logged in, which `$HOME/.claude-<name>` matches for a
`CLAUDE_CONFIG_DIR=$HOME/.claude-<name> claude` alias.

- **Credentials in the environment outrank the account.** `ANTHROPIC_API_KEY`,
  `ANTHROPIC_AUTH_TOKEN`, `CLAUDE_CODE_OAUTH_TOKEN`, `ANTHROPIC_PROFILE`, the federation
  pair (`ANTHROPIC_FEDERATION_RULE_ID` + `ANTHROPIC_ORGANIZATION_ID`) and the
  Bedrock/Vertex/Foundry selectors
  [take precedence](https://code.claude.com/docs/en/authentication#authentication-precedence)
  over a config dir's cached login, so `--account` alone would still run on them. `claudex`
  warns when you pass `--account` with one of them set. (An `apiKeyHelper` in the account's
  own settings wins too; that one belongs to the account, so there's nothing to warn about.)
- **Resume sessions from the account that created them.** Transcripts live under each
  config dir, so `--resume <id>` only finds that account's sessions. Inside **cmux**, a
  foreign id is worse than "No conversation found": cmux's `claude` wrapper looks for the
  transcript in `~/.claude` and, finding it there, re-exports `CLAUDE_CONFIG_DIR=$HOME/.claude`
  — the logged-out spelling above — after `claudex` has already printed your account. That
  happens with a plain `CLAUDE_CONFIG_DIR=… claude` alias too. No stored login is touched;
  don't `/login` from that session, just relaunch with `--account claude`.
- **The hooks are installed per account.** `install.sh` registers the plugin in the
  config dir it runs under, so install once for each account:
  `CLAUDE_CONFIG_DIR=$HOME/.claude-personal ./install.sh`. The sandbox policy files and
  `~/.claude/harness-trusted-roots.txt` stay shared across accounts.
- **The config-dir write protection covers the active account only.** See
  [What trusted roots can't reach](#what-trusted-roots-cant-reach).

## Auth context (API keys, Bedrock/Vertex)

`claudex` forwards the auth context you set in your shell — `ANTHROPIC_API_KEY`,
`ANTHROPIC_AUTH_TOKEN`, `CLAUDE_CODE_OAUTH_TOKEN`, `ANTHROPIC_PROFILE`, the
`ANTHROPIC_FEDERATION_RULE_ID`/`ANTHROPIC_ORGANIZATION_ID` pair, `ANTHROPIC_BASE_URL`,
`ANTHROPIC_MODEL`, `ANTHROPIC_SMALL_FAST_MODEL`, `CLAUDE_CODE_USE_BEDROCK`,
`CLAUDE_CODE_USE_VERTEX`, `CLAUDE_CODE_USE_FOUNDRY` — through to `claude`, and prints
which source won:

```
claudex: auth → env (ANTHROPIC_API_KEY)
claudex: auth → cached login (no auth env set)
```

This matters because some terminals put their own shim in front of `claude` and
**scrub those variables on the way through** (cmux unsets them so a new pane can't
inherit a stale key). Launched from such a terminal, `claudex` used to hand `claude`
an environment with your key removed, and the session silently fell back to whatever
credentials were cached on disk — a wrong-account run, or a 401 with nothing on screen
explaining why. `claudex` now opts into the wrapper's preserve hatch whenever you
actually set auth context. Export `CLAUDEX_NO_AUTH_PASSTHROUGH=1` to defer to the
wrapper's scrub instead.

Two things this deliberately does *not* change:

- **`--strict` still scrubs `ANTHROPIC_API_KEY` from bash subprocesses.** Your own
  session authenticates fine; a nested `claude -p` inside sandboxed bash does not (and
  couldn't reach the API anyway under the strict network block). That's the point.
- **An API key in the wrong variable is still an error** — `claudex` just names it now.
  `CLAUDE_CODE_OAUTH_TOKEN` takes an OAuth token (`sk-ant-oat01-…`); an `sk-ant-api03-…`
  key there authenticates *at launch* and then 401s mid-session, so `claudex` warns.

The policy files live at `~/.claude/harness/sandbox.base.json` and `sandbox.strict.json` —
edit them to taste (add a `denyRead` path, loosen a rule); changes take effect on the next
`claudex` launch, no reinstall.

## Configure: out-of-project writes (worktrees, siblings)

Two independent layers govern writes outside the project:

- **The hook location gate is OFF by default** — `guard-paths.py` (Edit/Write) and
  `guard-bash.py` section 3 no longer prompt when a write/create/delete lands outside the
  working directory. So git worktrees, sibling dirs, and scaffolding "just work" without an
  approval prompt. Re-enable the prompt by exporting `HARNESS_GATE_OUTSIDE_WORKDIR=1`.
- **The OS sandbox still applies** to *bash* subprocesses: it only lets bash write to the
  project + temp (+ trusted roots). The built-in Edit/Write tools are not sandboxed, so for
  them the hook gate above is the only location boundary.

To let *bash* write across sibling checkouts / git worktrees under the sandbox, list them as
trusted roots (this also re-trusts them for the hook gate when it's enabled):

```bash
# ~/.claude/harness-trusted-roots.txt  — one path or glob per line
~/projects/my-app-worktrees/*
~/projects/shared-lib
```

`claudex` feeds each listed root into **both** the sandbox `allowWrite` set (so bash
subprocess writes there aren't blocked) **and** `--add-dir` (so the built-in file tools
reach them). The file is re-read on every launch; the current project dir is always
trusted automatically, so you only list *siblings*.

### What trusted roots can't reach

Claude Code hard-denies bash writes to **its own configuration surface**, and that deny beats
`allowWrite` — listing one of these as a trusted root silently does nothing at the kernel
level:

```
~/.claude/{skills,hooks,agents,commands,workflows,routines,rules,output-styles,
           plugins,local,jobs,daemon,shell-snapshots,session-env,backups,projects}
~/.claude/{settings.json,CLAUDE.md,scheduled_tasks.json,launch.json,loop.md}
<project>/.claude/{settings.json,settings.local.json,skills,hooks}
```

Keep it that way. A file under `~/.claude/skills` is *instructions that load into Claude's
context*, so a writable skills dir turns any hijacked bash subprocess — or a prompt injection
driving one — into a way to author its own instructions for your next session. This is the
one hole the harness most wants shut. Tools that install into those dirs (skill managers,
plugin installers) need to run from a normal terminal, not from inside `claudex`.

Two exceptions are *not* denied and do work as trusted roots: `~/.claude/plans` and
`~/.claude/projects/*/memory` — both are Claude Code output, not configuration.

With more than one account, `~/.claude` above means **the session's own** config dir: the
sandbox protects
["`~/.claude`, or the directory `CLAUDE_CONFIG_DIR` points to"](https://code.claude.com/docs/en/sandboxing).
Under `claudex --account claude-personal` that is `~/.claude-personal`, and nothing says
`~/.claude` keeps the same protection. The trusted-roots file is shared by every account,
so never list any account's config dir (`~/.claude`, `~/.claude-*`) or a parent of one as
a trusted root.

One consequence worth knowing: `~/.claude/session-env` is on the deny list, so a **nested
`claude` cannot start** inside a `claudex` session — it exits with
`EPERM … mkdir '~/.claude/session-env/<uuid>'`. You therefore can't test a candidate sandbox
profile with `claude -p --settings <candidate>` from inside a sandboxed session; verify
profile changes after a real relaunch instead.

## Optional: a true global network allow-list

`claudex --strict` blocks **all** subprocess network. If instead you want an *allow-list*
(only Anthropic + npm + GitHub reachable, everything else blocked) you have to install it
as **managed settings**, because a launcher-scoped allow-list isn't enforceable
(`allowedDomains` alone doesn't deny others, and `deniedDomains:["*"]` blocks even the
allowed hosts — deny wins). Managed settings can express it:

```bash
sudo ./install.sh --managed-allowlist    # writes the OS managed-settings.json
```

⚠️ This is **global**: it restricts *every* claude session on the machine (plain `claude`
and base `claudex` too), not just `--strict`. Edit `settings/managed-network-allowlist.json`
first to set the domains you want. Undo with `sudo ./uninstall.sh --managed-allowlist`.

The allow-list also turns local port binding off, in two places. Base `claudex` turns it
on, and on macOS that lets a subprocess connect to localhost **without going through the
egress proxy**, so any local proxy (`ssh -D`, a dev proxy) would carry traffic the
allow-list never sees.

- **The template sets `allowLocalBinding: false`.** Managed settings outrank the
  `--settings` file `claudex` launches with, so this covers plain `claude` too, but only
  while `managed-settings.json` is the managed source Claude Code applies. Server-managed
  settings from your claude.ai organization, or an MDM profile, replace it unless they set
  `managedSourcesBehavior: "merge"`. `/status` shows which source applies.
- **`claudex` checks for itself.** At launch it reads `managed-settings.json` and
  `managed-settings.d/*.json`, and if any of them turns the allow-list on it writes `false`
  into its own settings. That holds whichever managed source Claude Code applies, and it
  covers allow-lists installed before the template had the line. It only sees an allow-list
  installed as a local managed file, the kind `install.sh` writes; one pushed through MDM
  or server-managed settings needs `allowLocalBinding: false` in that same source.

The template also sets `allowUnsandboxedCommands: false`, so the model can't step outside
the sandbox (and past the proxy) with `dangerouslyDisableSandbox`. Base `claudex` already
sets that through `--settings`; plain `claude` has nothing that does. Like the `false`
above it, this applies while `managed-settings.json` is the managed source Claude Code
applies. (Commands you type at the `!` prompt are outside all of this — see Limitations.)

The cost: with the allow-list installed, sandboxed commands on macOS can't bind a local
port (dev servers, Playwright, `jest --watch`). Linux ignores `allowLocalBinding` either
way. Never add `localhost`, `127.0.0.1`, `::1` or `*` to `allowedDomains`: the proxy would
then carry the same connections. (Precedence read from Claude Code 2.1.274's source, not
yet run end to end.)

For plain `claude` on an allow-list installed before this change, add
`"allowLocalBinding": false` under `sandbox.network` in
`/Library/Application Support/ClaudeCode/managed-settings.json` (needs `sudo`), then check
it with `python3 -m json.tool` on that file. A managed file that isn't valid JSON stops
every `claude` session from starting until it's fixed.

## The hooks (advisory layer)

Deliberately small and auditable — three tiers, applied in **every** session (they're
harmless in normal/ask modes, adding just the catastrophic hard-blocks):

| Tier | Behavior under bypass | Examples |
|------|-----------------------|----------|
| **deny**  | hard block (irreversible) | `rm -rf /` · `~` · `/*`, fork bomb, `dd`/`mkfs`/`>` to a raw device, `chmod -R` on `/`. Quoted spellings count: `rm -rf "/"` and `bash -c "rm -rf /"` are the same command. *(One exception — see “throwaway `$HOME`” below.)* |
| **ask**   | forces a manual-approval prompt | `sudo`, force-push to a protected/shared branch, `git reset --hard <sha\|HEAD~N>`, `git clean -f`, `git rebase` on a protected branch, `curl\|bash`. *(Writes/deletes/edits outside the project also ask when `HARNESS_GATE_OUTSIDE_WORKDIR=1`; that gate is **off by default**.)* |
| **allow** | silent pass-through (full bypass speed) | tests, builds, `git status`, reads, `commit --no-verify`, mutations inside the project or `/tmp`, force-push/rebase of a topic branch, out-of-project file writes (gate off), `git reset --hard origin/main` |

- **`guard-bash.py`** — `PreToolUse` on `Bash`. Catastrophic denies and gray-area asks. The
  out-of-project write/delete ask (section 3) is **off by default** (`HARNESS_GATE_OUTSIDE_WORKDIR=1` to enable).

**Throwaway `$HOME`.** `rm -rf ~` / `rm -rf "$HOME"` is denied because it wipes *your home* —
but when `$HOME` is a temp dir it wipes nothing you own, and the deny is just in the way. So
it is allowed when the home in effect resolves under `/tmp`, `$TMPDIR`, `/var/folders`, …,
either because the command line retargeted it (`export HOME="$TMPDIR/x" && rm -rf "$HOME"`,
the usual test-isolation idiom) or because the session already runs under a throwaway home
(CI, a container, a sandboxed run). This relaxes the *home* target only: `rm -rf /`, a root
wildcard, and an `rm` hidden in a `$(…)` substitution stay denied no matter what `$HOME` is,
and a home under a configured *trusted root* is a real home — trusted roots are where you
keep things, so they do not count as throwaway.
- **`guard-paths.py`** — `PreToolUse` on `Edit|Write|MultiEdit|NotebookEdit`. The
  out-of-project file gate; **off by default** (`HARNESS_GATE_OUTSIDE_WORKDIR=1` to enable).
  When on it matters because the sandbox does **not** cover the built-in file tools.
- **`nudge-tests.py`** — `Stop` hook. If you edited source and no test/check ran after, it
  nudges once (auto-detects `make`/`pytest`/`npm test`/`cargo`/`go test`/`tox`/`gradle`/
  `mvn`, **and checked-in runners invoked as scripts** — `./bin/check.sh`,
  `bash bin/check.sh`, `./scripts/test.sh`, `./run-tests.sh`). Silent on Q&A /
  docs-only / already-tested turns. It nudges **once per set of untested edits**:
  a nudge already in the transcript suppresses the next one until new code is
  edited, so answering "tests aren't applicable here" ends it. `stop_hook_active`
  alone is not enough — it only silences the immediate re-block, which is what
  let an earlier version re-fire at every later stop.

Every `deny`/`ask` is logged to `~/.claude/harness-audit.log` (JSONL) so you can tune the
regex lists in `guard-bash.py` (`DENY_RULES`, `GRAY_RULES`) from real usage.

## `gh` doesn't work in the sandbox — use `ghapi`

Every `gh` network call fails inside the sandbox, and the error blames the wrong thing:

```
$ gh auth status
X Failed to log in to github.com using token (GITHUB_TOKEN)
  - The token in GITHUB_TOKEN is invalid.
```

The token is fine. `GH_DEBUG=api gh api user` shows the real error:

```
tls: failed to verify certificate: x509: OSStatus -26276   # errSecInternalComponent
```

Go verifies TLS certificates on macOS by calling the Security framework, which reaches
`trustd` over XPC — a mach lookup Seatbelt denies. So `gh` cannot complete *any* HTTPS
request here, and no wrapper can rescue it. Nothing about this is `gh`-specific — it's in
Go's standard TLS path — so expect other Go CLIs that verify certs in-process to fail the
same way (only `gh` has been observed doing so here). `SSL_CERT_FILE` and
`GODEBUG=x509usefallbackroots=1` do **not** help — Go always uses the platform verifier
when `RootCAs` is nil.

`curl` and `python` are unaffected: they verify against OpenSSL's own CA bundle in-process
and never talk to `trustd`. `bin/ghapi` (installed to `~/.local/bin/ghapi`) is a
`gh api`-compatible client built on curl:

```bash
ghapi auth status                      # the check `gh auth status` gets wrong
ghapi user --jq .login
ghapi user -i                          # include response headers (scopes, rate limit)
ghapi repos/{owner}/{repo}/pulls --paginate --jq '.[].title'
ghapi -X POST repos/{owner}/{repo}/pulls \
  -f title='Fix the thing' -f head=my-branch -f base=main -f body='...'
ghapi graphql -f query='{viewer{login}}'
```

`{owner}`/`{repo}` resolve from the `origin` remote, `-F`/`-H`/`-i`/`--paginate`/`--jq`
behave as in `gh api`, and the token is passed via a curl `--config` file so it never
appears in `ps`. Other than `auth status`, the non-api subcommands (`gh pr create`,
`gh run watch`) are not reimplemented — use the REST endpoints directly. `-f` behaves as
in `gh api` with one deliberate exception, below.

### `-f` and `-F` are not interchangeable

Only `-F` expands `@file`. This bites hardest on the PR-body flag in the example above,
because getting it wrong fails *silently*:

```bash
ghapi ... -f body=@notes.md      # gh: posts the literal string "@notes.md"
ghapi ... -F body=@notes.md      # posts the file's contents
```

GitHub accepts that first request, drops the value it can't use, and returns 200 — so the
call exits 0 and the body you meant to send simply isn't there. Nothing reports it. `ghapi`
diverges from `gh` here and refuses `-f k=@path` when `path` exists, naming `-F` as the
fix. A leading `@` that *isn't* a path stays literal, since that's what `-f` is for:
`-f body='@octocat can you review'` still posts a real mention. A field spec with no `=`
at all (`-f body@notes.md`, a mistyped `=`) is refused for the same reason — it would
otherwise become a field *named* `body@notes.md`, which GitHub also drops with a 200.

Round-tripping a body through a file is not byte-exact: `jq -r` terminates its output with
a newline, so `--jq .body > b.md` followed by `-F body=@b.md` grows the body by one newline
per pass. Strip one trailing newline if the value has to survive verbatim.

`git` over HTTPS works normally (it uses curl), so ordinary fetch/push/PR flows are fine.

Under `claudex --strict` this is expected to fail, and that isn't a bug: strict mode denies
`GITHUB_TOKEN`/`GH_TOKEN` and blocks subprocess network entirely. Use plain `claudex` when
the task legitimately needs the GitHub API.

## Sandbox gotchas (things that fail in confusing ways)

Each of these has a trivial workaround; the cost is the time spent misdiagnosing them.
They all follow from the sandbox doing its job, and none indicate a broken install.

- **`gh` reports a TLS failure as an invalid token** — see the section above. The token
  is fine.
- **Don't use Python's `urllib` as an HTTP transport.** Its TLS works, but responses over
  ~5KB come back truncated (`IncompleteRead`, at a different offset each run) because the
  sandbox's HTTP/1.1 proxy hangs up early. curl negotiates HTTP/2 and returns the full
  body every time.
- **`/tmp` is not writable** — use `$TMPDIR`.
- **`/dev/stdout` cannot be opened**, so `open('/dev/stdout','w')` fails with `EPERM`.
  Writing to the already-open `sys.stdout` works; only the device path is blocked.
- **`git push -u` fails** with `could not lock config file .git/config`. The push itself
  succeeds — only the upstream-tracking write is denied, so name the remote and branch
  explicitly. Likewise `failed to store: 100001` is the keychain credential helper being
  unable to cache; it is noise, not a failure.
- **`make lint` needs `PYTHONPYCACHEPREFIX`** (already set in the Makefile). `compileall`
  writes `hooks/__pycache__` by default, and the sandbox denies writes to `hooks/` so the
  agent can't rewrite its own guards.
- **`install.sh` refuses to run inside a sandboxed session** — it probes `~/.claude` for
  writability and exits early. Run it from a normal terminal; the `!` prefix won't do.
  Note it *copies* rather than symlinks, so editing `bin/ghapi` in the repo does not
  change the installed copy until you reinstall.

### `dotnet test` needs two more things the sandbox can't give it

In base `claudex` without the managed allow-list, `allowLocalBinding` gets the .NET test
host past `bind()`, but on macOS two further
blocks sit behind it. Both are Claude Code sandbox gaps, not harness settings, so there is
nothing to flip here — these are the workarounds.

**1. The test host connects over a dual-stack socket, which the loopback rule doesn't
match.** `allowLocalBinding` emits `(allow network-outbound (remote ip "localhost:*"))`,
and Seatbelt's `localhost` covers `127.0.0.1` and `::1` — but *not* `::ffff:127.0.0.1`.
VSTest builds its client with a parameterless `new TcpClient`, which is an IPv6 socket
with `DualMode=True`, so `Connect(IPAddress.Loopback, …)` leaves as the v4-mapped form and
is denied. Measured against a loopback port the profile already allows:

```
AF_INET   127.0.0.1              -> OK
AF_INET6  ::1                    -> ECONNREFUSED   (rule matched; nothing listening)
AF_INET6  dual ::ffff:127.0.0.1  -> EPERM          (rule did not match)
```

Force the runtime onto IPv4 — per shell, or permanently in the test project:

```bash
export DOTNET_SYSTEM_NET_DISABLEIPV6=1
```
```xml
<ItemGroup>
  <RuntimeHostConfigurationOption Include="System.Net.DisableIPv6" Value="true" />
</ItemGroup>
```

**2. `dotnet restore` fails inside the sandbox, whatever the feed.** `getdomainname()`
reads the `kern.nisdomainname` sysctl, which isn't in the sandbox's read allow-list, so it
returns `EPERM`; `System.Net.CookieContainer`'s static constructor calls it, and NuGet's
HTTP stack builds one before any request goes out. The error names the feed and looks like
a network problem, but it fires before a single byte is sent:

```
error NU1301: Unable to load the service index for source https://…/index.json
error NU1301:   The type initializer for 'System.Net.CookieContainer' threw an exception.
error NU1301:   GetDomainName: -1
```

Restore from a normal terminal first, then `dotnet test --no-restore` inside the session.

## Limitations (know what this does and doesn't stop)

- The sandbox wraps **bash subprocesses**, not the built-in `Read`/`Edit`/`Write` tools —
  those are governed by the hooks + `--strict` deny rules. Both layers are needed.
- `claudex` (non-strict) leaves the network open, so a prompt-injection that reads an
  in-project secret could still exfiltrate it. Use `--strict` (or the managed allow-list)
  for untrusted work.
- The `--strict`/managed network filter matches on hostname (SNI); a determined attacker
  could domain-front. It's strong risk-reduction, not a cryptographic boundary.
- Non-strict `claudex` sets `sandbox.network.allowLocalBinding`, so a subprocess can reach
  **anything already listening on your machine** — an SSH-forwarded database, a container
  API, a `node --inspect` port (which is arbitrary code execution in an *unsandboxed*
  process, and therefore a way out of the filesystem wall). It can also bind `0.0.0.0` and
  accept connections from your LAN. None of that traverses the egress proxy or records a
  violation. `--strict` pins it off (that's the profile for code you don't trust), and so
  does the managed allow-list.
- **A repo's own settings can widen the sandbox, and `--settings` can't take it back.**
  In `.claude/settings.json` or the gitignored `.claude/settings.local.json`, Claude Code
  honors `sandbox.excludedCommands` (commands it runs **outside** the sandbox — no
  filesystem wall, no proxy), `sandbox.filesystem.allowWrite` (host paths a subprocess may
  write) and `sandbox.filesystem.allowRead` (paths re-opened inside `--strict`'s denyRead,
  `~/.ssh` included). `allowUnsandboxedCommands: false` doesn't cover any of it, and the
  settings merge concatenates arrays, so claudex can add to each list but never empty it.
  The same goes for `sandbox.network.allowUnixSockets` and `allowMachLookup`, and for
  `Edit(...)` rules in `permissions.allow` — Claude Code builds the sandbox's write-allow
  set from those too, so `Edit(//Users/you/.ssh/**)` is a kernel-level write grant with no
  mention of the sandbox at all.
  `claudex` therefore **refuses to launch** (exit 4) when it finds one, naming the file and
  the values. It checks `settings.json` at the launch directory and
  `settings.local.json` at both the launch directory and the canonical git root, following
  a worktree's `.git` pointer back to the main checkout the way Claude Code does. Base mode
  takes `CLAUDEX_ALLOW_PROJECT_SANDBOX_SETTINGS=1` (loudly) for repos whose settings are
  yours; `--strict` has no override. The scalar siblings — `enableWeakerNestedSandbox`,
  `enableWeakerNetworkIsolation`, `network.allowAllUnixSockets` — need no refusal: both
  policy files pin them `false`, and `--settings` outranks a repo for a scalar.
- **A repo's own hooks run outside the sandbox** on every tool call, and hook lists merge
  like the rest, so claudex can't remove them either. Refusing would block the many repos
  with legitimate hooks, so `claudex` names the file on stderr and launches. Read them
  before you trust a clone.
- **Commands you type at the `!` prompt are not sandboxed**, by design since Claude Code
  2.1.260 — they run like your own terminal, whatever the policy file says. The wall is
  around what the *model* runs.
- For fully unattended runs, prefer a container/VM (e.g. Anthropic's devcontainer with its
  iptables egress firewall) — that isolates the kernel and network, which no host-level
  sandbox can fully do.

## Uninstall

```bash
./uninstall.sh                        # remove launcher, policy files, plugin + its copy
sudo ./uninstall.sh --managed-allowlist   # if you installed the global allow-list
```

`--managed-allowlist` only deletes a managed-settings.json that holds this repo's
allow-list and nothing else. If your company's MDM put hooks, MCP policy, login rules or
their own sandbox denies in the same file — or you merged our block into theirs by hand, as
the section above says — it refuses and names what else is in there, so removing our
allow-list can't quietly remove their policy from every session; remove our keys by hand in
that case. It also checks the `_installedBy` marker the template carries, because a
company's own Claude Code allow-list has the same key names as ours. Values aren't
compared, so editing `allowedDomains` (which the section above tells you to do) still
leaves the file ours to remove.

Your `~/.claude/harness-trusted-roots.txt` and `~/.claude/harness-audit.log` are left in
place; delete them by hand if you want them gone.

## License

MIT — see [LICENSE](LICENSE).
