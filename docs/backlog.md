# Backlog

## Audit log path is unrestricted

`[audit] path` can point anywhere, and the hook appends a JSON line (including
the command text) on every decision. A `.security-hook.toml` in a cloned repo
can set it to a file such as `~/.bashrc` and turn on appends to it. Options:
restrict the path to a fixed directory, make `[audit]` user-config only, or
refuse paths outside `~/.local/state`.

## omp before 19.3 honours bash `cwd`

omp 19.3.0 dropped bash's `cwd` input, and the hook now checks every bash
call in the session cwd (`tests/integration/omp.test.ts`). An older omp still
runs the command in that `cwd`: a relative `rm -rf data` sent with
`"cwd": "/srv/app"` runs in `/srv/app` but is checked against the session
cwd. The code before the fix had a hole there too (it checked the field's
directory, which a newer omp ignores). The project declares no minimum omp
version. Options: block a bash call whose `cwd` field lies outside the
session cwd, or declare omp >= 19.3.0 in the README.

## Test harness gaps

- No test guards the `env_remove` lines in the git tests'
  (`tests/git_hooks.rs`, `tests/git_old_path.rs`, `tests/git_send_pack.rs`)
  `git` helpers; removing them only shows up when the suite runs with a
  leaked `GIT_DIR`, as in the red runs recorded in their commits.

## Stopped: rules the dotfiles global git hooks rely on

The dotfiles repo installs global git hooks on this Mac (no commits or pushes
on master/main; Conventional Commits). It asked for these
[hook bypass](glossary.md#hook-bypass) rules. The work was stopped by the user
before any rule code was written; whether to resume is
[Q1](open-questions.md).

Already covered by the code, not yet confirmed by a test written for this list:
`--no-verify` / `-n`; `-c hook.*`; `git config` writes to `hook.*` keys
(including an empty `hook.<name>.event`); `GIT_CONFIG_NOSYSTEM=` and
`GIT_CONFIG_SYSTEM=`.

Not covered:

- **git invoked as `/usr/bin/git`.** Apple's git skips hooks defined in git
  config, so it skips the global hooks. Plan: block hook-running git invoked
  as `/usr/bin/git`, `/Library/Developer/CommandLineTools/usr/bin/git`,
  Xcode.app's git and `xcrun git`, with a message to use `git` (Homebrew).
  Out of scope by the director's call: a `PATH` change that puts an old git
  first, and old gits at other paths.
  - Source claim, git 2.54.0 release notes
    (`Documentation/RelNotes/2.54.0.adoc` in the git docs): "Hook commands are
    now allowed to be defined (possibly centrally) in the configuration files,
    and run multiple of them for the same hook event."
  - Opt-in test, [`tests/git_old_path.rs`](../tests/git_old_path.rs)
    (`#[ignore]`, outside `just ci`; run with
    `cargo test --test git_old_path -- --ignored`; fails when `/usr/bin/git`
    is missing). `/usr/bin/git` commits without running a pre-commit hook
    defined in global git config, which the `git` on PATH runs. Run on
    2026-12-09 with `/usr/bin/git` 2.39.5 (Apple Git-154) and git 2.56.1. Red
    runs: `OLD_GIT` set to `/opt/homebrew/bin/git` failed on "ran the config
    hook"; the hook event changed to `pre-commitx` failed on the control
    assertion. Passed again on 2026-12-13 with the same versions. A resumed
    rule moves it into `just ci`.
- **`git send-pack <remote> master`** runs no pre-push hook.
  - Opt-in test, [`tests/git_send_pack.rs`](../tests/git_send_pack.rs)
    (`#[ignore]`, outside `just ci`; run with
    `cargo test --test git_send_pack -- --ignored`). Run on 2026-12-09 with
    git 2.56.1. Red runs: `send-pack` replaced by `push` failed on "ran
    pre-push"; `--dry-run` added failed on the remote-updated assertion; the
    hook renamed to `pre-pushx` failed on the control assertion. Passed again
    on 2026-12-13 with git 2.56.1. A resumed rule moves it into `just ci`.
- **Edit/Write and shell writes to the global hooks**:
  `~/.config/git/hooks/*`, `/opt/homebrew/etc/git-hooks/*` and
  `/opt/homebrew/etc/gitconfig`.

## Known gaps

Reported by the PR #4 reviews; the code before PR #4 had them too.

- `git restore` or `git checkout` of `.security-hook.toml` (overwrites the
  [project config](glossary.md#project-config)); `rm -rf ~/.config`.
- Quotes splitting a protected path inside shell code the parser can't read
  (`echo 'echo x > .git/"config"' | bash`, `python -c`), where only the
  one-line text rule applies; a variable holding one
  (`F=.git/config; echo x > $F`), and `cd .git && echo x > config`.
- The global hooks directory: its path is in git config, which the hook
  doesn't read.
- An alias the user already has plus `-n` at the call (`git ci -n`).
- `export -n HOME` and `read HOME`.
- Hook-framework skip switches beyond `SKIP`, `HUSKY`, `HUSKY_SKIP_HOOKS`,
  `LEFTHOOK`, `LEFTHOOK_EXCLUDE`, `OVERCOMMIT_DISABLE` and
  `SKIP_SIMPLE_GIT_HOOKS`. That these skip hooks, and that the frameworks'
  uninstall commands remove their hooks, are assumptions from the reviewers'
  knowledge of the frameworks' docs; none is installed here. Wrong ones only
  over-block.
- Git run from scripts, recipes or git libraries, and commands built at
  runtime by interpreters.
- `sudo` forms that need a password.

## Known false positives

- The one-line text rule blocks a redirect followed by a mere mention of a
  protected path on the same line (`git log > out; cat .git/config`,
  `echo x > .git/hooks.md`), and a write command whose source is protected
  (`cp .git/config /tmp/x`). The code before PR #4 had the same rule.
- `HOME` or a skip switch set for a non-git command in the same command line
  as git that may run hooks (`HOME=/tmp/h npm test; git commit -m x`).
- `git config alias.ci commit` (an alias running a hook command).
- Prose that quotes these forms, such as a PR body passed on the command line
  (`gh pr create --body "..."`); pass it with `--body-file`.
- `time X='infi*' ls` is blocked as `infisical`.

## Performance

The hook runs with a 1 s timeout, and a hook that times out does not block
(Claude Code hooks docs, as quoted by a reviewer; not run end to end). The
last PR #4 review saw some allowed inputs take about 480 ms where the code
before PR #4 took 365 ms; the slowdown predates the last two changes and wasn't traced.
