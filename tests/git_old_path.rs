//! Claims about Apple's git at `/usr/bin/git` that a `git.old_git` rule would
//! rely on: it would block hook-running git invoked as `/usr/bin/git` because
//! that git skips the user's global hooks, which are defined in git config.
//! The rule is stopped, not written (docs/backlog.md, "Stopped: rules the
//! dotfiles global git hooks rely on"), so this test is opt-in, outside
//! `just ci`. macOS only: runs `/usr/bin/git` and the `git` on PATH in
//! throwaway repos, and fails when `/usr/bin/git` is missing. Run with
//! `cargo test --test git_old_path -- --ignored`.
//!
//! Source claim, git 2.54.0 release notes (Documentation/RelNotes/2.54.0.adoc):
//! "Hook commands are now allowed to be defined (possibly centrally) in the
//! configuration files, and run multiple of them for the same hook event."

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use tempfile::TempDir;

const OLD_GIT: &str = "/usr/bin/git";
const PATH_GIT: &str = "git";
const HOOK_EVENT: &str = "pre-commit";

/// A scratch HOME whose global config (via GIT_CONFIG_GLOBAL; no system
/// config) defines a hook for `HOOK_EVENT` that refuses with
/// `CONFIG-HOOK-REFUSED`, and an empty repo `r` made by `git`.
fn home_with_config_hook(git: &str) -> (TempDir, PathBuf) {
    let dir = TempDir::new().unwrap();
    let home = dir.path().to_path_buf();
    std::fs::write(
        home.join("gitconfig"),
        format!(
            "[user]\n\tname = t\n\temail = t@example.invalid\n\
             [hook \"refuse\"]\n\tevent = {HOOK_EVENT}\n\
             \tcommand = \"echo CONFIG-HOOK-REFUSED >&2; exit 1\"\n"
        ),
    )
    .unwrap();
    let out = run(git, &home, &home, &["init", "-q", "r"]);
    assert!(out.status.success(), "{git} init: {}", stderr(&out));
    (dir, home)
}

/// Clears the repo-locating variables a git hook running the suite would
/// pass down, so git acts on the throwaway repos only.
fn run(git: &str, home: &Path, cwd: &Path, args: &[&str]) -> Output {
    Command::new(git)
        .args(args)
        .current_dir(cwd)
        .env_remove("GIT_DIR")
        .env_remove("GIT_INDEX_FILE")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_CONFIG_PARAMETERS")
        .env("HOME", home)
        .env("GIT_CONFIG_GLOBAL", home.join("gitconfig"))
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap_or_else(|e| panic!("{git} must run: {e}"))
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).to_string()
}

fn commit(git: &str, home: &Path) -> Output {
    run(
        git,
        home,
        &home.join("r"),
        &["commit", "--allow-empty", "-m", "x"],
    )
}

// Claim:    /usr/bin/git commits without running a pre-commit hook defined in
//           global git config (hook.<name>.event and hook.<name>.command).
// Scope:    a scratch global config via GIT_CONFIG_GLOBAL and no system config;
//           real use reads the user's ~/.gitconfig, where the global hooks are
//           assumed to be defined the same way. Seen with /usr/bin/git 2.39.5
//           (Apple Git-154) and git 2.56.1 on PATH.
// Relied on by: nothing yet; the stopped git.old_git rule.
// Fails if: /usr/bin/git runs hooks defined in config (an Apple git at 2.54 or
//           later): its commit is refused with CONFIG-HOOK-REFUSED, and the
//           "ran the config hook" assertion fails.
// Control:  the git on PATH, in the same setup, is refused with
//           CONFIG-HOOK-REFUSED, so the hook is defined and runnable; a broken
//           hook definition fails the control assertion.
#[test]
#[ignore = "backlog: stopped rules; see docs/backlog.md"]
fn old_apple_git_skips_hooks_defined_in_config() {
    assert!(
        Path::new(OLD_GIT).exists(),
        "{OLD_GIT} is missing: this claim needs macOS with the Command Line Tools"
    );

    let (_control_dir, home) = home_with_config_hook(PATH_GIT);
    let control = commit(PATH_GIT, &home);
    assert!(
        !control.status.success() && stderr(&control).contains("CONFIG-HOOK-REFUSED"),
        "control: git on PATH must run the config hook and be refused: {}",
        stderr(&control)
    );

    let (_dir, home) = home_with_config_hook(OLD_GIT);
    let out = commit(OLD_GIT, &home);
    assert!(
        out.status.success() && !stderr(&out).contains("CONFIG-HOOK-REFUSED"),
        "{OLD_GIT} ran the config hook: {}",
        stderr(&out)
    );
    let log = run(
        OLD_GIT,
        &home,
        &home.join("r"),
        &["log", "-1", "--format=%s"],
    );
    assert_eq!(String::from_utf8_lossy(&log.stdout).trim(), "x");
}
