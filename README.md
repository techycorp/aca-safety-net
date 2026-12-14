# Autonomous Coding Agent (ACA) Safety Net

> **Note:** This project is a hard fork of [claude-code-safety-net](https://github.com/kenryu42/claude-code-safety-net) by kenryu42. Primary attribution goes to the original project.
>
> **Inherited from original:** Two-level config system (user + project with merging), secrets protection, destructive command detection, shell-aware parsing, custom rules, fail-open design.
>
> **New in this fork:** Claude-driven rewrite in Rust (original is Python), TOML config format (original uses JSON), cloud CLI protection (Heroku, AWS, GCloud), dependency file protection, audit logging.

A fast, Rust-based security hook for autonomous coding agents. Blocks access to sensitive files, dangerous commands, and environment variable exposure.

**Currently supports Claude Code.** We plan to add support for [opencode](https://github.com/sst/opencode) and other autonomous coding tools. Contributions welcome!

## Features

- **Zero Config**: Works out of the box with pretty good defaults—no configuration required
- **Fast**: <5ms execution (vs 50-100ms for Python alternatives)
- **Secrets Protection**: Blocks read access to `.env`, credentials, SSH keys, API tokens
- **Cloud CLI Protection**: Blocks secret-exposing commands from Heroku, AWS, and GCloud CLIs, and token-printing GitHub CLI commands
- **Destructive Command Detection**: Blocks `rm -rf` outside working directory, dangerous git operations
- **Shell-Aware**: Parses command chains (`&&`, `||`, `|`, `;`), strips wrappers (`sudo`, `env`, `bash -c`)
- **Configurable**: Optional TOML config to extend defaults with custom rules
- **Dependency Protection**: Prompts for approval before editing package manifests (supply chain defense)
- **Paranoid Mode**: Optional strict mode that blocks ANY mention of sensitive files

## Quick Start

### 1. Build and Install

```bash
just install
# Installs binary to ~/.local/bin/ and config to ~/.config/aca-safety-net/
# Ensure ~/.local/bin is in your PATH
```

### 2. Configure Claude Code

Add to `~/.claude/settings.json`:

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash|Read|Edit|Write|Grep|Glob|NotebookEdit",
        "hooks": [
          {
            "type": "command",
            "command": "aca-safety-net",
            "timeout": 1
          }
        ]
      }
    ]
  }
}
```

### 3. oh-my-pi (omp)

`just install` also copies `omp/aca-safety-net.ts` to `~/.omp/agent/hooks/pre/`, where omp loads it for every session. No omp configuration is needed.

The hook sends each omp tool call to `aca-safety-net --agent omp`, which translates it to the Claude Code tool the same rules check:

| omp tool | Checked as |
|----------|------------|
| `bash` | `Bash`, in the session cwd (omp's `bash` takes no `cwd` since omp 19.3.0, and ignores one) |
| `read`, `write` | `Read`, `Write` (`path` as `file_path`) |
| `edit` | `Edit`, once per target path: `path`, `paths`, or each `@@:open PATH` line of a sloppy-mode `input` |
| `grep`, `glob` | `Grep`, `Glob` |
| `eval` (Python) | `Bash` running `python -c CODE`, plus each `!cmd`, `%magic` and `%%bash` cell body as a shell command |
| `eval` (JavaScript) | `Bash` running `node -e CODE` |
| any other tool | path checks on its `path`, `file_path` and `paths` fields |

The hook fails closed: a missing binary, a crash, a timeout or unparseable input blocks the call. So does a call to one of the tools above without the field the table relies on (`command`, `path`, `paths`, `code`), or an `eval` in a language other than `py` or `js`: omp's format changed, and the block says aca-safety-net needs an update. An ask decision opens omp's confirm dialog. omp's `--no-extensions` flag, or removing the hook file, turns the protection off.

What the translation relies on about omp (tool and input names, hook events, edit forms, Python magics) is checked against the installed omp by integration tests (`tests/integration/omp.test.ts`, run with `just test-omp`, part of `just ci`). They run the `omp` on PATH against a scripted model in a scratch HOME, and fail when `omp`, `bun` or `python` is missing.

## Configuration

**No configuration required.** The hook includes hardcoded security defaults that protect against common threats out of the box.

### Hardcoded Defaults

The following protections are always active:

- **Sensitive files**, in toggleable groups:
  - `env_files`: `.env`, `.envrc`
  - `direnv`: `.direnv/`, `direnvrc`, `~/.config/direnv/`
  - `mise`: `.mise*`, `mise.toml`, `mise.<name>.toml`, `.config/mise/`, `/etc/mise/` (config only; tools mise installs under `~/.local/share/mise/` stay readable)
  - `shadowenv`: `.shadowenv.d/`
  - `credentials`: `credentials`, `secrets`, `.netrc`, `.npmrc`, `.pypirc`, `.git-credentials`
  - `keys`: `.pem`, `.key`, `id_rsa`, `id_dsa`, `id_ecdsa`, `id_ed25519` (case-insensitive)
  - `ssh`: everything under `.ssh/` except `*.pub`, `config`, `known_hosts`, `authorized_keys` (readable, never writable)
  - `cloud`: `.kube/config`, `kubeconfig`, `.aws/credentials`, `.config/gcloud/`, `.config/gh/hosts.yml`, `.docker/config.json`, `containers/auth.json` (registry logins)
  - `history`: `_history`, `.bash_history`, `.zsh_history`
- **Env-loading tools** (toggleable): `direnv`, `shadowenv`, and the secret-exposing `mise` subcommands (see [mise](#mise))
- **Always locked**: `infisical`, `env`, `printenv`, `ps` showing environments (`-E`, dash-less `e`)
- **Read commands**: `cat`, `head`, `tail`, `less`, `more`, `grep`, `rg`, `ag`, `sed`, `awk`, `strings`, `xxd`, `hexdump`, `bat`, `view`
- **Deny rules**: `set`, `declare -x`, `export`, `history`, `/proc/*/environ`, docker/podman env exposure and inspect, agent writes to the hook's own config files
- **Dependency protection**: Enabled for all standard package manifests

### Optional Config Files

To add custom rules or override settings, create config files that are loaded and merged in order:

1. `~/.config/aca-safety-net/config.toml` (user-level, global)
2. `.security-hook.toml` (project-level, in cwd)

**Merge behavior:**
- Arrays (`sensitive_files`, `deny`, `patterns`) are **extended** (your patterns added to defaults)
- Maps (`sensitive_groups`, `tools`) are **merged** per key
- Scalars override only when set to a non-default value, so a project file that omits a setting keeps the user value
- Both files apply every setting; project config can relax protections as well as tighten them. The agent cannot edit either file.

`just install` only writes the user config if it doesn't exist yet.

### SSH Keys

SSH private keys get stricter treatment than other sensitive files, governed by the `ssh` group (on by default, not part of `secretless`):

- **Any Bash command** that mentions `.ssh` or a default key name (`id_rsa`, `id_ed25519`, ...) is blocked, not just read commands. This covers `cp`, `tar`, `scp`, `base64`, `python -c "open(...)"`, `$(...)`, globs (`~/.ssh/*`), `ls ~/.ssh`, and `cd ~/.ssh && ...`.
- **Readable:** `~/.ssh/config`, `known_hosts`, `authorized_keys`, and any `*.pub`. Nothing under `.ssh` is writable by an agent (Edit, Write, NotebookEdit, or Bash `>`, `tee`, `cp`, `mv`, `rm`, `sed -i`, ...).
- **No explicit keys:** `ssh`/`scp`/`sftp -i`, `-o IdentityFile=`, `rsync -e 'ssh -i ...'`, and `GIT_SSH_COMMAND` / `core.sshCommand` with a key are blocked. Agents connect with `ssh <host-alias>` and let `~/.ssh/config` or ssh-agent pick the key.
- **Human-only commands:** `ssh-add`, `ssh-keygen`, and `ssh-copy-id` are blocked anywhere in a command, with a message telling the agent to ask the user to run them. `ssh-keyscan` is allowed.
- **File tools:** Read, Edit, Write, Grep (`path`, `glob`), Glob (`path`, `pattern`), and NotebookEdit are all checked. Add `Grep|Glob|NotebookEdit` to the hook matcher (see Installation) for the last three.

If your private keys live outside the filesystem (1Password SSH agent, Secretive), you can turn this off with `[sensitive_groups] ssh = false`. The `keys` group still covers key-named files.

**Limits:** the hook matches command text. It cannot see paths assembled at runtime (e.g. from base64), `find ~ -name 'id_*' -exec cat {} +`, or file access through MCP servers.

### Relaxing Env-File Protection

If secrets never touch disk (e.g. they are injected at runtime with `infisical run`), env files and the tools that load them are just config. Turn their protection off in the **user config**:

```toml
# All at once
profile = "secretless"

# Or piecemeal
[sensitive_groups]
env_files = false        # .env, .envrc readable/stageable

[tools.direnv]
enabled = false          # allow all direnv commands

[tools.mise]
allow_subcommands = ["run"]   # allow these on top of the safe defaults
```

- Explicit `[sensitive_groups]` / `[tools]` entries override the profile.
- `allow_subcommands` matches the literal subcommand (`direnv allow`, `direnv "allow"`, also inside `$(...)` or `bash -c`). Flag-prefixed, variable, glob and command-word-substitution forms stay blocked. For mise, leading global flags (`-C dir`, `--cd=dir`, `-q`, ...) are skipped and aliases count as their full name (`r` is `run`).
- `mise env` stays blocked even with mise disabled, because the `env` analyzer is always on.
- `mise token` (prints your git provider token), `mise mcp` (serves mise's env and config to a client) and `mise trust` (lets a config load its env, hooks and `exec` templates; the agent is told to ask you to run it) are always blocked; no profile or `[tools.mise]` setting allows them. So is a mise subcommand that can't be known before the command runs (`mise $SUB`, `mise $(...)`, an unknown global flag, `xargs mise`), since it could be one of those.

### mise

mise is allowed except for subcommands that can expose secrets. Based on `mise --help` for mise 2026.10.3.

- **Blocked:** `env`, `hook-env`, `set` (lists and reads values), `config` (`config get`), `exec`/`x`, `en`, `run`/`r`, `watch`, `tasks`, `token` (prints git provider tokens), `mcp` (serves env values), `trust` (trusting a config is your call; the agent is told to ask you), `ssh`, `bootstrap`, `deps`, `daemons`, `oci`, `tool-stub`, `test-tool`. Also `doctor`, `settings`, `generate`, `edit` and `dotfiles`, which may show config or file contents and aren't verified safe.
- **Unknown subcommands are blocked**, because `mise <name>` runs the task of that name. A bare `mise`, or one whose subcommand can't be determined (`mise $X`), is blocked too.
- **Allowed:** everything else, e.g. `install`, `use`, `ls`, `ls-remote`, `which`, `where`, `latest`, `outdated`, `upgrade`, `prune`, `plugins`, `untrust`, `activate`, `shell`, `version`, `help`.
- Reading mise config files stays blocked by the `mise` sensitive group.
- Caveats: `install`/`use` run plugin code and `[hooks]` from already-trusted config, and `implode` uninstalls mise. None print secrets on their own.
- Unknown group, tool or profile names produce a warning and leave protection on.
- If your user config lists a built-in pattern in `sensitive_files` (older installs copied all defaults there), that copy keeps blocking after its group is disabled. A warning tells you which to remove.

### Example Config

```toml
# Add extra sensitive file patterns (merged with the enabled built-in groups)
sensitive_files = [
    'my-company-secrets',
]

# Add custom deny rules (merged with defaults)
[[deny]]
tool = "Bash"
pattern = 'curl.*-d\\s+@'
reason = "Blocks curl file uploads"

# Allow force push to specific branches (default: block all)
[git]
force_push_allowed_branches = ["feature/*"]

# Enable paranoid mode (blocks ANY mention of sensitive files)
[paranoid]
enabled = true

# Enable audit logging
[audit]
enabled = true
path = "~/.config/aca-safety-net/audit.log"
```

## What Gets Blocked

### Sensitive Files (Read + Bash)

- `.env`, `.envrc`, `.env.local`, `.env.production`, `.env.test`
- Safe variants are **allowed**: `.env.example`, `.env.sample`, `.env.template`, `.env.dist` (including with extra segments like `.env.test.example`, `.env.production.sample`)
- SSH keys: `id_rsa`, `id_ed25519`, `id_ecdsa`
- Credentials: `.aws/credentials`, `.config/gcloud/`, `.netrc`, `.npmrc`
- Certificates: `*.pem`, `*.key`
- History files: `.bash_history`, `.zsh_history`

### How Bash Commands Are Checked

Every tool rule below (env-loading tools, cloud CLIs, git, rm, find, uv, pipenv; everything except the ssh rules) checks each place the shell would **run** the tool. A tool that only appears as data is allowed (`grep -i mise src`, `brew install direnv`, `git commit -m "fix infisical"`, `grep 'kubectl get secret' runbook.md`).

The command is parsed, not regex-matched:

- **Command positions:** after `;` `&&` `||` `|` `&` newlines and `(`, past leading assignments, redirections and reserved words (`if`, `do`, `!`, `{`, ...). `for`/`case`/`select` word lists and `function` names are data.
- **Substitutions:** `$(...)`, backticks, `<(...)`, `>(...)`, also inside double quotes, `${...}` and unquoted heredocs, are parsed recursively.
- **Obfuscation:** quote removal (`'infi''sical'`), backslash escapes, `$'\x69...'`, case (`Infisical`), paths (`/opt/bin/mise`, `=mise`), brace expansion (`{mise,x}`) and globs (`mis?`) are resolved before matching.
- **Wrappers:** `sudo`, `timeout`, `nohup`, `xargs`, `find -exec`, `env`, `nice`, `strace`, `gdb --args`, `docker run|exec`, `kubectl exec`, `npx`/`uvx`/`pnpm dlx` (the package spec counts), `uv run`, `op run`, `mise exec`, `direnv exec`, `nix shell -c`, and more are looked through.
- **Code strings:** `bash -c`, `eval`, `su -c`, `ssh host CMD`, `watch`, `trap`, `alias`, assignment values (`GIT_SSH_COMMAND=...`), `git -c alias.x=!...`, `ssh -o ProxyCommand=...`, `rsync -e`, `tar --to-command`, and similar are parsed as shell. Text piped or redirected into a shell (`... | sh`, `bash <<EOF`) is searched for the name anywhere. Interpreter code (`python -c`, `perl -e`, `awk`, `sed .../e`, ...) is blocked when it names the tool and can start a process.
- **Writes to protected files** (the hook's own config, and git config and hooks): redirect targets are checked after quote removal, also inside `bash -c` scripts and substitutions (`> "$(realpath ~/.gitconfig)"`), and so are the file arguments of write commands (`tee`, `cp`, `mv`, `ln`, `install`, `rsync`, `dd`, `truncate`, `sed -i`, `perl -i`), including a copy into a `.git` dir. A one-line text rule (a `>` or a write command, then a protected path later on the line) also applies to every command, which covers shell code the parser can't read (`python -c "os.system(...)"`, `... | bash`); it also blocks a redirect followed by a mere mention of a protected path (`git log > out; cat .git/config`).
- **Unknown wrappers:** `somewrapper direnv allow` is blocked when the tool is followed by one of its known subcommands (for mise, only the secret-exposing ones).
- **Global flags:** flags before or between subcommands are skipped (`kubectl -n prod get secret`, `gcloud --project p secrets versions access`, `git -C repo reset --hard`). An unknown flag is tried both as a switch and as taking a value.
- **Fail closed:** text that can't be parsed, or nests too deeply, is searched for the name anywhere, and the words after it are checked. Comments are checked both as comments and as code. A secret-printing CLI whose arguments can't be seen (`... | xargs gcloud auth`, a container image like `amazon/aws-cli`) is blocked.

Side effects of failing closed: an assignment whose value is the tool name (`X=mise`) is blocked, and a comment that mentions the tool and contains an unbalanced quote may be blocked.

### Env-Loading Tools (Bash)

`infisical`, `direnv`, `mise` (secret-exposing subcommands), `shadowenv`, `env`, `printenv` and `gprintenv` are blocked wherever the shell would run them.

### Environment Exposure (Bash)

- `printenv`, `set`, `export`, `declare -x`
- `history` (exposes command history which may contain secrets)
- `/proc/*/environ`
- `ps` forms that print environments, wherever the shell would run `ps`: `-E` in a dashed
  option group (`ps -E`, `ps -Eww -p 123`) and `e` in a dash-less one (`ps eww`, `ps axe`).
  A process started under `infisical run` holds its secrets in its environment, and `ps`
  prints it for any process you own. `ps -e`/`ps -ef` ("all processes") stay allowed.
- `docker inspect`, `docker exec ... env`

### Destructive Git Operations

- `git checkout --` (discards changes)
- `git reset --hard` (discards all uncommitted changes)
- `git push -f` to main/master/develop/release
- `git branch -D` (force delete; off alone with `[git] allow_branch_force_delete = true`)
- `git stash drop`, `git stash clear`
- `git clean -f`

The above are off with `[git] block_destructive = false`.

- `git add .env` (blocks staging sensitive files; off with `[git] block_add_sensitive = false`)

Combined short flags count (`git clean -fd`, `git push -fu origin main`, `git branch -d -f`).

### Git Hook Bypass

Agents may not skip or turn off git hooks. Blocked:

- `--no-verify` and its abbreviations (`--no-v`...) on any git subcommand but the read-only ones (`grep`, `log`, `show`, `diff`, ...); `-n` on `commit` and `am`, also in clusters (`-anm`); `--no-post-rewrite` on `commit` and `rebase`.
- `git -c` or `--config-env` overrides of `core.hooksPath`, `hook.*`, `include.path` or `includeIf.*.path`, and aliases that run a hook command (`commit`, `am`, `merge`, `pull`, `push`, `rebase`) or skip hooks.
- `git config` writes to those keys at any scope, `git config --edit`, and section renames or removals of `core`, `hook`, `alias` or `include`.
- `GIT_CONFIG_GLOBAL`, `GIT_CONFIG_SYSTEM`, `GIT_CONFIG_NOSYSTEM`, `GIT_CONFIG_COUNT`, `GIT_CONFIG_KEY_n`, `GIT_CONFIG_VALUE_n` and `GIT_CONFIG_PARAMETERS` assignments.
- `HOME` or `XDG_CONFIG_HOME` (set or unset), or a hook-framework skip switch (`SKIP`, `HUSKY`, `HUSKY_SKIP_HOOKS`, `LEFTHOOK`, `LEFTHOOK_EXCLUDE`, `OVERCOMMIT_DISABLE`, `SKIP_SIMPLE_GIT_HOOKS`), set in a command that runs git that may run hooks.
- `rm`, `unlink`, `trash`, or a `chmod` that can make a hook unrunnable, on `.git/hooks` (git's `.sample` files are exempt); `pre-commit`, `prek`, `lefthook` or `husky` `uninstall`, and `overcommit --uninstall`.
- Edit/Write of `.git/config`, `.git/hooks/*`, `~/.gitconfig` or `~/.config/git/config`, and shell writes to them (see [How Bash Commands Are Checked](#how-bash-commands-are-checked)).

Off with `[git] block_hook_bypass = false`. Editing a repo's own tracked hook definitions (`.husky/`, `.pre-commit-config.yaml`) stays allowed. Known gaps are in [docs/backlog.md](docs/backlog.md).

### Dangerous rm Operations

- `rm -rf /` or system directories (`/home`, `/etc`, `/usr`, etc.)
- `rm -rf` outside current working directory
- `rm -rf ../../..` (parent traversal)
- Allowed: `rm -rf` in cwd or `/tmp`
- Any `rm` whose targets are supplied at runtime: `xargs rm`, `find -exec rm {} +`, `find -ok rm`, `parallel rm` (`rm.unknown_targets`)
- `find -delete`

### Cloud CLI Secret Exposure

These are blocked in **every** context, including when the output is passed as an argument (`curl -d "$(gcloud secrets versions access ...)"`, `helm --set pw=$(kubectl get secret ...)`) or assigned to a variable. Once the agent can mint a credential into a command, it can come back through `curl -v`, `set -x`, error output or logs, and the agent can act as that identity. Ask the user to run these.

#### Kubernetes
- `kubectl get secret` / `secrets` / `secret/NAME` / `secrets,configmaps` (also the `k` alias in command position)

#### Heroku
- `heroku auth:token` (the long-lived API token, unlike the short-lived cloud tokens below)
- `heroku config` / `heroku config:get` (exposes env vars)
- `heroku pg:credentials` / `heroku redis:credentials` (database credentials)

#### GitHub CLI
- `gh auth token`, `gh auth status --show-token`/`-t`, `gh auth git-credential` (the long-lived login token; gh reads it itself, so nothing needs it printed)
- `gh alias set` with an `auth` expansion (would hide the above behind a new name)
- `gh secret` stays allowed: GitHub returns secret names, never values

#### AWS
- `aws secretsmanager get-secret-value` (retrieves secrets)
- `aws ssm get-parameter --with-decryption` (decrypts parameters)
- `aws kms decrypt` (decrypts data)
- `aws iam list-access-keys` / `aws iam create-access-key` (access key exposure)
- `aws configure export-credentials` (exports credentials)
- **Allowed on purpose:** `aws sts get-session-token` and `aws sts assume-role`. They return temporary credentials that expire on their own, not the long-lived keys in `~/.aws/credentials`, which stay blocked.

#### GCloud
- `gcloud secrets versions access` (retrieves secret values)
- `gcloud sql users set-password --password=...` (password in the command)
- **Allowed on purpose:** `gcloud auth print-access-token`, `gcloud auth print-identity-token` and `gcloud auth application-default print-access-token`. They print short-lived tokens (about an hour by default), not the refresh token or service-account key behind them, which stay blocked along with `~/.config/gcloud/`.

#### Azure
- Commands that print tokens, keys, connection strings, SAS tokens or secrets, e.g. `az keyvault secret show`, `az storage account keys list`, `az webapp config appsettings list` (see `src/rules/azure.rs` for the full list)
- **Allowed on purpose:** `az account get-access-token`. It prints a short-lived access token (about an hour), not the refresh token or service-principal secret behind it.

**Allowed**: Non-secret queries like `aws s3 ls`, `gcloud config list`, `kubectl get pods`, `az group list`, `heroku apps`

## Dependency File Protection

This hook intercepts Edit/Write operations on package manifests and requires user approval before changes are applied. Because hooks operate at a lower layer than the UI, this protection works even when "accept edits" is enabled in Claude Code.

### Why This Matters

**1. LLM Training Lag**

LLMs have a knowledge cutoff date, meaning they suggest package versions that were current during training—often months or years behind. When an agent adds `requests==2.28.0` but the current version is `2.31.0`, you miss security patches and bug fixes. Worse, the agent may suggest packages that have been deprecated, renamed, or superseded entirely.

**2. Software Supply Chain Attacks**

Supply chain attacks have become one of the most critical vectors for compromising systems:

- **Typosquatting**: Malicious packages with names similar to popular ones (`reqeusts` vs `requests`)
- **Dependency confusion**: Attackers publish malicious packages to public registries that shadow private package names
- **Compromised maintainers**: Legitimate packages taken over by malicious actors
- **Version injection**: Specific versions containing malware

An agent editing `package.json` or `Cargo.toml` directly bypasses your opportunity to review what's being added. ACA Safety Net forces the agent to ask you before editing these files every time, even with "accept edits" enabled.

### Recommended: Soft Policy

ACA Safety Net provides the **hard policy** (the hook that forces approval). However, we highly recommend also adding a **soft policy** via agent instructions. This is not part of aca-safety-net, but complements it well.

Add to your `~/.claude/CLAUDE.md` or project's `CLAUDE.md`:

```markdown
## Supply Chain Security

You must NEVER add packages directly by editing dependency files.
Always use the package manager's CLI:

- cargo: `cargo add <package>`
- npm/yarn/pnpm: `npm install <package>`, `yarn add`, `pnpm add`
- uv: `uv add <package>`
- poetry: `poetry add <package>`
- bundler: `bundle add <gem>`
- go: `go get <package>`
```

This instructs the agent to use CLI commands instead of editing files directly. To complete the protection, we highly recommend adding these commands to the `ask` section in `~/.claude/settings.json`:

```json
{
  "permissions": {
    "ask": [
      "Bash(cargo add:*)",
      "Bash(npm install:*)",
      "Bash(yarn add:*)",
      "Bash(pnpm add:*)",
      "Bash(pip install:*)",
      "Bash(uv add:*)",
      "Bash(gem install:*)",
      "Bash(bundle add:*)",
      "Bash(go get:*)",
      "Bash(brew install:*)",
      "Bash(brew tap:*)",
      "Bash(mise install:*)"
    ]
  }
}
```

This defers package installation approval back to you, letting you review exactly what's being installed before it happens.

**Why both?** The soft policy reduces friction—the agent learns to use CLI commands and won't trigger the aca-safety-net approval prompt unnecessarily. The hard policy (aca-safety-net) is your safety net when the agent ignores instructions or makes mistakes.

### Why Ask, Not Deny?

We use "ask" mode instead of blocking outright because agents can still add legitimate value to package manifests:

- Editing `[package]` metadata in `Cargo.toml`
- Configuring build settings, features, or workspace options
- Updating `[tool.pytest]` or `[tool.ruff]` sections in `pyproject.toml`
- Modifying `scripts` in `package.json`

A hard deny would prevent all of these. Ask mode lets you approve configuration changes while catching dependency additions.

### Protected Files

By default, the hook protects:

| File | Ecosystem |
|------|-----------|
| `Cargo.toml` | Rust |
| `pyproject.toml` | Python |
| `requirements.txt` | Python |
| `package.json` | Node.js |
| `Gemfile` | Ruby |
| `go.mod` | Go |
| `pom.xml` | Java (Maven) |
| `build.gradle` / `build.gradle.kts` | Java/Kotlin (Gradle) |
| `composer.json` | PHP |
| `Package.swift` | Swift |

### Configuration

```toml
[dependencies]
enabled = true  # set to false to disable
patterns = [
    '(^|/)Cargo\.toml$',
    '(^|/)pyproject\.toml$',
    '(^|/)package\.json$',
    # ... add custom patterns
]
```

## Paranoid Mode

Enable paranoid mode to block ANY command that mentions sensitive files, not just read commands:

```toml
[paranoid]
enabled = true
extra_patterns = [
    'secret',
    'password',
]
```

With paranoid mode enabled, even `ls .env` or `echo ".env created"` will be blocked. Paranoid mode uses the enabled sensitive groups, so a disabled group is not checked here either.

## Custom Rules

Add custom rules to block or allow specific patterns:

```toml
[[rules]]
name = "block_curl_upload"
tool = "Bash"
pattern = 'curl.*-d\\s+@'
action = "block"
reason = "Blocks curl file uploads"

[[rules]]
name = "allow_safe_api"
tool = "Bash"
pattern = 'curl.*api\\.example\\.com'
action = "allow"
```

## How It Works

1. Claude Code invokes the hook via stdin (JSON with `tool_name`, `tool_input`)
2. Hook loads hardcoded defaults, then merges optional config from `~/.config/aca-safety-net/config.toml`, then `.security-hook.toml`. Config warnings are printed to stderr.
3. For Bash: checks deny rules and sensitive patterns, then parses the command into every place it runs a program and checks each tool rule there
4. For Read: checks file path against sensitive patterns
5. For Edit/Write: checks if file matches dependency patterns (returns "ask" for approval)
6. Exit 0 = allow, Exit 2 = block (message shown to Claude)

### Fail-Open Design

The hook fails open (allows) on:
- Stdin read errors
- JSON parse errors
- Invalid regex patterns in custom config

**Note:** Missing config files do NOT cause fail-open. Hardcoded defaults always apply, ensuring protection even without any configuration.

This design prevents the hook from breaking Claude Code if misconfigured while maintaining baseline security.

## Architecture

```
stdin JSON → Parse HookInput → Load Config
                                    ↓
                    ┌───────────────┴───────────────┐
                    ▼                               ▼
               Bash Tool                       Read Tool
                    │                               │
      1. Check deny rules              1. Check deny rules
      2. Paranoid mode check           2. Sensitive patterns
      3. Read cmd + sensitive          3. Decision
      4. Parse exec sites                      ↓
         ($(), bash -c, wrappers,    Allow or Block
          xargs, find -exec, ...)
      5. Tool rules on each site
         (cloud CLIs, env tools,
          git, rm, find, uv, pipenv)
      6. ssh rules
```

## Known Limitations

Cannot detect or prevent:
- Variable expansion: `rm -rf $VAR`
- Symlink traversal
- Indirect file access: `python -c "open('.env')"`
- Network exfiltration: `curl -d @.env`
- Shell aliases
- Encoded/obfuscated commands

For the tool rules (env-loading tools, cloud CLIs, git, rm, ...), these are out of scope:
- Execution from files: `source f`, scripts, Makefiles, `just` recipes, `package.json` scripts, git config aliases, container image entrypoints, cron
- A variable as the command: `X=mise; $X env` (the assignment itself is blocked, but `$X` from the environment is not)
- Names assembled at runtime: `$(printf 'mi%s' 'se')`, base64, `rev`
- Renamed or copied binaries, and shell functions or aliases defined earlier in the session
- History re-execution (`!!`, `fc`)
- Remote environment semantics: a command run over `ssh` or in a container is checked as if it ran locally
- Commands run remotely by a tool's own subcommand, e.g. `heroku run printenv`

Under omp, `eval` code is checked with the same text rules as `python -c` / `node -e`, so the limits above apply to it: code that reads environment variables or opens a sensitive file is not blocked unless it names a blocked tool or an SSH key path.

This is static analysis only - it cannot execute commands to determine their actual behavior.

## Development

```bash
just test      # Run the cargo tests (the git tests need git)
just test-omp  # Run the omp integration tests (need omp, bun, python)
just release   # Build release
just install   # Build and install
just ci        # Full CI check (fmt, lint, test, test-omp)
```

## License

MIT
