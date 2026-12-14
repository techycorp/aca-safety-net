# Open questions

**Terms**
- [`hook bypass`](glossary.md#hook-bypass): an agent skipping or turning off git hooks; the rule set that blocks it.
- [`project config`](glossary.md#project-config): a repo's `.security-hook.toml`.

Q1. Resume the stopped `hook bypass` rules that the dotfiles global git hooks rely on?
    Problem: the user stopped this work before any rule code was written. Three gaps stay open: git invoked as `/usr/bin/git`, `git send-pack`, and writes to the global hooks and `/opt/homebrew/etc/gitconfig`. Their two tests are committed as opt-in tests outside `just ci`, [`tests/git_old_path.rs`](../tests/git_old_path.rs) and [`tests/git_send_pack.rs`](../tests/git_send_pack.rs) (details in [backlog.md](backlog.md#stopped-rules-the-dotfiles-global-git-hooks-rely-on)).
    a) resume as one PR from master, moving the two tests into `just ci`
    b) resume one rule per PR
    c) leave them out
    **Recommended: a.** The global hooks are live, so these gaps are open on this Mac today; one small PR keeps the review to a single round.

Q2. Block restoring or deleting the hook's own config (`git restore .security-hook.toml`, `rm -rf ~/.config`)?
    Problem: both change the `project config` or remove the user config without writing it, so today's rules allow them; the code before PR #4 did too.
    a) block both
    b) block `git restore`/`git checkout` of `.security-hook.toml` only
    c) leave them allowed
    **Recommended: b.** Restoring a tracked `project config` from another branch is a plausible agent action; `rm -rf ~/.config` is not.
