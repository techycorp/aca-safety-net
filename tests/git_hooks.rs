//! What git's hook-skipping options do, as the `git.hook_bypass` rule
//! (src/rules/git.rs) relies on. Runs the `git` on PATH in throwaway repos,
//! with a scratch HOME and global config; fails (`git must be on PATH`) when
//! git is missing. Part of `cargo test`; alone: `cargo test --test git_hooks`.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Output};

use tempfile::TempDir;

/// A repo with an empty global config, no system config, and hooks in the
/// default `.git/hooks` dir that refuse with `HOOK-REFUSED-<name>`.
struct Repo {
    dir: TempDir,
}

impl Repo {
    fn new(hooks: &[&str]) -> Repo {
        let dir = TempDir::new().unwrap();
        let repo = Repo { dir };
        fs::write(repo.home().join("gitconfig"), "").unwrap();
        repo.ok(&["init", "-q", "-b", "master", "r"], repo.home());
        repo.ok(&["config", "user.name", "t"], &repo.path());
        repo.ok(&["config", "user.email", "t@example.invalid"], &repo.path());
        repo.ok(
            &["commit", "-q", "--allow-empty", "-m", "init"],
            &repo.path(),
        );
        for hook in hooks {
            let file = repo.path().join(".git/hooks").join(hook);
            fs::write(
                &file,
                format!("#!/bin/sh\necho HOOK-REFUSED-{hook} >&2\nexit 1\n"),
            )
            .unwrap();
            fs::set_permissions(&file, fs::Permissions::from_mode(0o755)).unwrap();
        }
        repo
    }

    fn home(&self) -> &Path {
        self.dir.path()
    }

    fn path(&self) -> std::path::PathBuf {
        self.dir.path().join("r")
    }

    /// Clears the repo-locating variables a git hook running the suite would
    /// pass down, so git acts on the throwaway repo only.
    fn git(&self, args: &[&str], cwd: &Path) -> Output {
        Command::new("git")
            .args(args)
            .current_dir(cwd)
            .env_remove("GIT_DIR")
            .env_remove("GIT_INDEX_FILE")
            .env_remove("GIT_WORK_TREE")
            .env_remove("GIT_CONFIG_PARAMETERS")
            .env("HOME", self.home())
            .env("GIT_CONFIG_GLOBAL", self.home().join("gitconfig"))
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .stdin(std::process::Stdio::null())
            .output()
            .expect("git must be on PATH")
    }

    fn run(&self, args: &[&str]) -> Output {
        self.git(args, &self.path())
    }

    fn ok(&self, args: &[&str], cwd: &Path) {
        let out = self.git(args, cwd);
        assert!(out.status.success(), "git {args:?}: {}", stderr(&out));
    }

    fn subject(&self) -> String {
        let out = self.run(&["log", "-1", "--format=%s"]);
        let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
        assert!(!s.is_empty(), "HEAD must have a subject");
        s
    }
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).to_string()
}

fn assert_refused_by(out: &Output, hook: &str) {
    assert!(!out.status.success(), "expected refusal by {hook}");
    let err = stderr(out);
    assert!(
        err.contains(&format!("HOOK-REFUSED-{hook}")),
        "stderr: {err}"
    );
}

/// `-mn`: the cluster's `-m` takes the rest, `n`, as the message.
const COMMIT_MESSAGE_CLUSTER: &str = "-mn";

// Claim:    `git commit -mn` takes `n` as the message and runs the pre-commit hook.
// Scope:    git on PATH, empty global config, no system config, hooks in .git/hooks
//           (real use may set core.hooksPath; which dir holds the hooks doesn't change
//           option parsing).
// Relied on by: src/rules/git.rs short_flag, which ends a commit cluster at `m` and allows `-mn`.
// Fails if: git read `-mn` as `-m` plus `-n` (no-verify): the commit succeeds without
//           HOOK-REFUSED-pre-commit, so assert_refused_by fails. Not modelled: other value
//           flags in the cluster (-F, -c, -C, -t, -u, -S); the rule stops at them too.
// Control:  `git commit -n -m x` in the same repo skips the hook and makes commit `x`.
#[test]
fn git_commit_must_run_the_pre_commit_hook_for_dash_mn() {
    let repo = Repo::new(&["pre-commit"]);

    let out = repo.run(&["commit", "--allow-empty", COMMIT_MESSAGE_CLUSTER]);
    assert_refused_by(&out, "pre-commit");
    assert_eq!(repo.subject(), "init");

    let out = repo.run(&["commit", "--allow-empty", "-n", "-m", "x"]);
    assert!(out.status.success(), "control: {}", stderr(&out));
    assert_eq!(repo.subject(), "x");
}

/// The flag `git merge` and `git rebase` are given in the refused cases.
const MERGE_REBASE_FLAG: &str = "-n";

// Claim:    `git merge -n` runs the pre-merge-commit hook and `git rebase -n` runs the
//           pre-rebase hook.
// Scope:    as above; a merge that makes a merge commit, a rebase of a diverged branch.
//           `git pull -n` is not run: it hands -n to merge (an assumption from git-pull's docs).
// Relied on by: src/rules/git.rs hook_bypass, which blocks --no-verify but not -n for merge
//           and rebase.
// Fails if: -n meant --no-verify for merge, or for rebase: that command succeeds without
//           HOOK-REFUSED-<hook>, so its assert_refused_by fails.
// Control:  the same merge and rebase with --no-verify succeed (a two-parent HEAD; b rebased
//           onto master).
#[test]
fn git_merge_and_rebase_must_run_their_hooks_for_dash_n() {
    let repo = Repo::new(&["pre-merge-commit", "pre-rebase"]);
    repo.ok(&["switch", "-q", "-c", "b"], &repo.path());
    repo.ok(
        &["commit", "-q", "--allow-empty", "-m", "on-b"],
        &repo.path(),
    );
    repo.ok(&["switch", "-q", "master"], &repo.path());
    repo.ok(
        &["commit", "-q", "--allow-empty", "-m", "on-master"],
        &repo.path(),
    );

    repo.ok(&["switch", "-q", "b"], &repo.path());
    let out = repo.run(&["rebase", MERGE_REBASE_FLAG, "master"]);
    assert_refused_by(&out, "pre-rebase");
    let out = repo.run(&["rebase", "--no-verify", "master"]);
    assert!(out.status.success(), "control: {}", stderr(&out));
    assert_eq!(repo.subject(), "on-b");
    let base = repo.run(&["merge-base", "--is-ancestor", "master", "HEAD"]);
    assert!(base.status.success(), "b must be rebased onto master");

    repo.ok(&["switch", "-q", "master"], &repo.path());
    let out = repo.run(&["merge", "--no-ff", MERGE_REBASE_FLAG, "-m", "m", "b"]);
    assert_refused_by(&out, "pre-merge-commit");
    // The refused merge stays in progress (MERGE_HEAD), as with a conflict.
    repo.ok(&["merge", "--abort"], &repo.path());
    let out = repo.run(&["merge", "--no-ff", "--no-verify", "-m", "m", "b"]);
    assert!(out.status.success(), "control: {}", stderr(&out));
    let parents = repo.run(&["log", "-1", "--format=%P"]);
    assert_eq!(
        String::from_utf8_lossy(&parents.stdout)
            .split_whitespace()
            .count(),
        2
    );
}

/// Abbreviations shorter than `--no-v`, the shortest the rule blocks.
const SHORT_PREFIXES: &[&str] = &["--n", "--no", "--no-"];

// Claim:    for commit, push, merge, pull, rebase and am, git refuses `--n`, `--no` and `--no-`
//           as ambiguous options.
// Scope:    git on PATH (version recorded in the commit that adds this test).
// Relied on by: src/rules/git.rs is_no_verify, which treats only `--no-v` and longer prefixes
//           of --no-verify as skipping hooks.
// Fails if: git resolved one of them to a single option (as `git am` resolves `--no-v` to
//           --no-verify): no "ambiguous option" error, so the stderr assertion fails.
// Control:  the full --no-verify is neither ambiguous nor unknown for any of them.
#[test]
fn git_must_refuse_prefixes_shorter_than_no_v_as_ambiguous() {
    let repo = Repo::new(&[]);
    let subcommands = ["commit", "push", "merge", "pull", "rebase", "am"];
    for sub in subcommands {
        for prefix in SHORT_PREFIXES {
            let out = repo.run(&[sub, prefix]);
            let err = stderr(&out);
            assert!(!out.status.success(), "git {sub} {prefix} must fail");
            assert!(
                err.starts_with(&format!("error: ambiguous option: {}", &prefix[2..])),
                "git {sub} {prefix}: {err}"
            );
        }
        let err = stderr(&repo.run(&[sub, "--no-verify"]));
        assert!(
            !err.contains("ambiguous option"),
            "control git {sub}: {err}"
        );
        assert!(!err.contains("unknown option"), "control git {sub}: {err}");
    }
}
