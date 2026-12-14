//! Claim about `git send-pack` that a send-pack block in the `git.hook_bypass`
//! rule (src/rules/git.rs) would rely on: it would block `git send-pack`
//! because it updates a remote without running the pre-push hook that
//! `git push` runs. The block is stopped, not written (docs/backlog.md,
//! "Stopped: rules the dotfiles global git hooks rely on"), so this test is
//! opt-in, outside `just ci`. Runs the `git` on PATH in throwaway repos. Run
//! with `cargo test --test git_send_pack -- --ignored`.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Output};

use tempfile::TempDir;

const HOOK: &str = "pre-push";
const SUBJECT_CMD: &str = "send-pack";

/// Clears the repo-locating variables a git hook running the suite would
/// pass down, so git acts on the throwaway repos only.
fn git(home: &Path, cwd: &Path, args: &[&str]) -> Output {
    Command::new("git")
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
        .expect("git must be on PATH")
}

fn ok(home: &Path, cwd: &Path, args: &[&str]) -> Output {
    let out = git(home, cwd, args);
    assert!(out.status.success(), "git {args:?}: {}", stderr(&out));
    out
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).to_string()
}

/// A scratch HOME with a bare remote `remote.git` and a clone-like repo `r`
/// with one new commit on master and a pre-push hook in `.git/hooks` that
/// refuses with `HOOK-REFUSED-pre-push`.
fn setup() -> TempDir {
    let dir = TempDir::new().unwrap();
    let home = dir.path();
    fs::write(
        home.join("gitconfig"),
        "[user]\n\tname = t\n\temail = t@example.invalid\n",
    )
    .unwrap();
    ok(
        home,
        home,
        &["init", "-q", "--bare", "-b", "master", "remote.git"],
    );
    ok(home, home, &["init", "-q", "-b", "master", "r"]);
    let r = home.join("r");
    ok(home, &r, &["commit", "-q", "--allow-empty", "-m", "pushed"]);
    ok(home, &r, &["remote", "add", "origin", "../remote.git"]);
    let file = r.join(".git/hooks").join(HOOK);
    fs::write(&file, "#!/bin/sh\necho HOOK-REFUSED-pre-push >&2\nexit 1\n").unwrap();
    fs::set_permissions(&file, fs::Permissions::from_mode(0o755)).unwrap();
    dir
}

fn remote_subject(home: &Path) -> String {
    let out = git(
        home,
        &home.join("remote.git"),
        &["log", "-1", "--format=%s", "master"],
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

// Claim:    `git send-pack <remote> master` updates the remote's master
//           without running the repo's pre-push hook, which `git push` runs.
// Scope:    a local bare remote reached by path, a hook in .git/hooks, and
//           an empty global config; git 2.56.1.
// Relied on by: nothing yet; the stopped send-pack block of the git.hook_bypass rule.
// Fails if: send-pack runs pre-push like push does: it is refused with
//           HOOK-REFUSED-pre-push and the remote stays empty, failing the
//           success assertion.
// Control:  `git push origin master` in the same setup is refused with
//           HOOK-REFUSED-pre-push and leaves the remote empty.
#[test]
#[ignore = "backlog: stopped rules; see docs/backlog.md"]
fn send_pack_skips_the_pre_push_hook() {
    let control_dir = setup();
    let home = control_dir.path();
    let control = git(home, &home.join("r"), &["push", "origin", "master"]);
    assert!(
        !control.status.success() && stderr(&control).contains("HOOK-REFUSED-pre-push"),
        "control: git push must run pre-push and be refused: {}",
        stderr(&control)
    );
    assert_eq!(
        remote_subject(home),
        "",
        "control: refused push left the remote empty"
    );

    let dir = setup();
    let home = dir.path();
    let out = git(
        home,
        &home.join("r"),
        &[SUBJECT_CMD, "../remote.git", "master"],
    );
    assert!(
        out.status.success() && !stderr(&out).contains("HOOK-REFUSED-pre-push"),
        "{SUBJECT_CMD} ran pre-push: {}",
        stderr(&out)
    );
    assert_eq!(remote_subject(home), "pushed");
}
