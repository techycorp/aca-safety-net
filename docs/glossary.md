# Glossary

### Exec site

Short: a place a command runs.

A spot in a shell command where the shell would run a program, as opposed to where the program's name only appears as text.

The parser in `src/shell/exec_sites/` turns a command into these sites (command positions, nested scripts, substitutions, assignments, redirect targets), and each tool rule checks them.

### Hook bypass

Short: skipping git hooks.

An agent skipping or turning off the git hooks that check its commits and pushes, and the rule set that blocks it.

The `git.hook_bypass` rule in `src/rules/git.rs`, with the protected-write checks in `src/rules/writes.rs` and the deny patterns in `src/config.rs`; off with `[git] block_hook_bypass = false`.

### Project config

Short: a repo's safety-net settings.

The `.security-hook.toml` file in the directory an agent works in, which adds settings on top of the user config.

Merged after the user config at load; agents may not write or delete it.

### User config

Short: your own safety-net settings.

The settings file in your home directory that applies to every project.

`~/.config/aca-safety-net/config.toml`, merged over the built-in defaults and under the project config; `just install` keeps an existing one.

### Write target

Short: the file a command writes.

The file a shell command would write to, such as the file after a `>`.

Recorded by the parser after quote removal, including inside nested scripts, and checked against the protected paths by `src/rules/writes.rs`.
