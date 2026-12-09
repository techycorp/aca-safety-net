//! Shell commands that write or delete a protected file: the hook's own
//! config, and (with `git.block_hook_bypass`) git config and hook files.
//! Checks each redirect's target after quote removal, including redirects in
//! nested scripts (`bash -c "..."`), and the arguments of write commands.
//! Commands that run shell code the parser can't read (`... | bash`) also
//! get the broad one-line text rules.

use crate::config::CompiledConfig;
use crate::decision::Decision;
use crate::shell::exec_sites::{ExecSites, SiteKind};
use once_cell::sync::Lazy;
use regex::Regex;

/// Programs that run shell code they get at runtime (stdin, arguments built
/// by another command), which the parser can't read.
const CODE_RUNNERS: &[&str] = &[
    "sh", "bash", "zsh", "dash", "ksh", "mksh", "fish", "eval", "xargs",
];

/// The broad one-line text rules from before the parser checks: a `>` or a
/// write command, then a protected path later on the line. Used for commands
/// that run shell code the parser can't read.
static OPAQUE_HOOK_CONFIG: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(>[^&]|\b(tee|cp|mv|ln|install|rsync|dd|truncate|perl)\b|\bsed\b.*\s-i).*(\.security-hook\.toml|\.config/aca-safety-net/config\.toml)|>(\.security-hook\.toml|\.config/aca-safety-net/config\.toml)").unwrap()
});
static OPAQUE_GIT: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(>[^&]|\b(tee|cp|mv|ln|install|rsync|dd|truncate|perl)\b|\bsed\b.*\s-i).*(\.git/(config|hooks)|(~|\$HOME|/Users/[^/\s]+|/home/[^/\s]+)/(\.gitconfig|\.config/git/config))|>(\.git/(config|hooks))").unwrap()
});

/// Whether the command runs a shell, `eval` or `xargs`, by any word's basename.
fn runs_code(command: &str) -> bool {
    command
        .split(|c: char| c.is_whitespace() || "|;&(){}'\"`$<>".contains(c))
        .filter_map(|w| w.rsplit('/').next())
        .any(|w| CODE_RUNNERS.contains(&w))
}

/// The target, and each word inside it, so a protected path wrapped in a
/// substitution (`"$(realpath ~/.gitconfig)"`) is seen.
fn candidates(target: &str) -> impl Iterator<Item = &str> {
    std::iter::once(target).chain(
        target
            .split(|c: char| c.is_whitespace() || "()`\"'".contains(c))
            .filter(|w| !w.is_empty()),
    )
}

/// Commands that write the files named in their arguments.
const WRITERS: &[&str] = &[
    "tee", "cp", "mv", "ln", "install", "rsync", "dd", "truncate", "sed", "perl",
];

/// Commands that copy or move into a directory named in their arguments.
const INTO_DIR: &[&str] = &["cp", "mv", "ln", "install", "rsync"];

/// Commands that delete the files named in their arguments.
const DELETERS: &[&str] = &["rm", "unlink", "trash"];

/// Whether a `sed` or `perl` call edits files in place.
fn in_place(name: &str, args: &[String]) -> bool {
    args.iter().any(|a| match name {
        "sed" => {
            a == "--in-place"
                || a.starts_with("--in-place=")
                || (a.starts_with('-')
                    && !a.starts_with("--")
                    && a[1..].starts_with(|c| c != 'e' && c != 'f')
                    && a.contains('i'))
        }
        "perl" => a.starts_with('-') && !a.starts_with("--") && a[1..].contains('i'),
        _ => true,
    })
}

pub fn analyze_writes(command: &str, sites: &ExecSites, config: &CompiledConfig) -> Decision {
    let hooks = config.raw.git.block_hook_bypass;
    let config_block = || {
        Decision::block(
            "self_config.write",
            "Writes the aca-safety-net config; ask the user to edit it",
        )
    };
    let git_block = || {
        Decision::block(
            "git.hook_bypass",
            "Writes git config or a git hook, which can turn git hooks off; ask the user",
        )
    };
    if runs_code(command) {
        if OPAQUE_HOOK_CONFIG.is_match(command) {
            return config_block();
        }
        if hooks && OPAQUE_GIT.is_match(command) {
            return git_block();
        }
    }
    for target in sites.write_targets().flat_map(candidates) {
        if is_hook_config(target) {
            return config_block();
        }
        if hooks && is_git_hooks_file(target) {
            return git_block();
        }
    }
    for inv in sites.invocations(WRITERS, &[]) {
        if inv.kind != SiteKind::Command || !in_place(&inv.name, &inv.argv) {
            continue;
        }
        for arg in &inv.argv {
            let arg = arg.strip_prefix("of=").unwrap_or(arg);
            for path in candidates(arg) {
                if is_hook_config(path) {
                    return config_block();
                }
                if hooks && is_git_hooks_file(path) {
                    return git_block();
                }
            }
        }
        let dest = (inv.kind == SiteKind::Command && INTO_DIR.contains(&inv.name.as_str()))
            .then(|| destination(&inv.name, &inv.argv))
            .flatten();
        if let Some(dest) = dest {
            if is_hook_config_dir(dest) {
                return config_block();
            }
            if hooks && is_git_dir(dest) {
                return git_block();
            }
        }
    }
    for inv in sites.invocations(DELETERS, &[]) {
        if inv.kind == SiteKind::Command
            && inv.argv.iter().any(|a| candidates(a).any(is_hook_config))
        {
            return config_block();
        }
    }
    Decision::allow()
}

/// The hook's project or user config.
fn is_hook_config(path: &str) -> bool {
    path == ".security-hook.toml"
        || path.ends_with("/.security-hook.toml")
        || path.ends_with("/aca-safety-net/config.toml")
}

/// Options of `cp`, `mv`, `ln` and `install` that take a separate value.
const VALUE_OPTS: &[&str] = &[
    "-S", "--suffix", "-m", "--mode", "-o", "--owner", "-g", "--group",
];

/// Options of `rsync` that take a separate value.
const RSYNC_VALUE_OPTS: &[&str] = &[
    "--exclude",
    "--include",
    "--filter",
    "-f",
    "--exclude-from",
    "--include-from",
    "--files-from",
    "-e",
    "--rsh",
    "--rsync-path",
    "--log-file",
    "--backup-dir",
    "--compare-dest",
    "--copy-dest",
    "--link-dest",
    "--temp-dir",
    "-T",
    "--chmod",
    "--chown",
    "--partial-dir",
];

/// Where a copy or move writes: the `-t`/`--target-directory` value, or the
/// last of two or more operands.
fn destination<'a>(name: &str, args: &'a [String]) -> Option<&'a str> {
    let mut operands = Vec::new();
    let mut i = 0;
    while let Some(a) = args.get(i) {
        if a == "--" {
            operands.extend(args[i + 1..].iter().map(String::as_str));
            break;
        }
        if name != "rsync" {
            if a == "-t" || a == "--target-directory" {
                return args.get(i + 1).map(String::as_str);
            }
            if let Some(v) = a.strip_prefix("--target-directory=") {
                return Some(v);
            }
        }
        let value_opts = if name == "rsync" {
            RSYNC_VALUE_OPTS
        } else {
            VALUE_OPTS
        };
        if value_opts.contains(&a.as_str()) {
            i += 2;
            continue;
        }
        if !a.starts_with('-') {
            operands.push(a.as_str());
        }
        i += 1;
    }
    (operands.len() >= 2).then(|| operands[operands.len() - 1])
}

/// The dir holding the hook's user config.
fn is_hook_config_dir(path: &str) -> bool {
    let p = path.trim_end_matches('/');
    p.ends_with("/aca-safety-net") && (p.contains(".config/") || p.contains("XDG_CONFIG_HOME"))
}

/// A repo's `.git` dir, as a copy or move destination.
fn is_git_dir(path: &str) -> bool {
    let p = path.trim_end_matches('/');
    p == ".git" || p.ends_with("/.git")
}

/// A repo's config or hooks, the user's global git config, or either
/// computed with `git rev-parse`.
fn is_git_hooks_file(path: &str) -> bool {
    in_git_dir(path) || is_global_git_config(path) || computed_git_path(path)
}

fn in_git_dir(path: &str) -> bool {
    path.match_indices(".git/").any(|(i, m)| {
        let at_start = i == 0 || path.as_bytes()[i - 1] == b'/';
        let rest = &path[i + m.len()..];
        at_start
            && (rest == "config"
                || rest.ends_with("/config")
                || rest.ends_with("config.worktree")
                || rest == "hooks"
                || rest.starts_with("hooks/"))
    })
}

fn is_global_git_config(path: &str) -> bool {
    let home = |dir: &str| {
        matches!(dir, "~" | "$HOME" | "${HOME}")
            || [("/Users/", 7), ("/home/", 6)].iter().any(|(p, n)| {
                dir.starts_with(p) && !dir[*n..].is_empty() && !dir[*n..].contains('/')
            })
    };
    let under_home = |suffix: &str| path.strip_suffix(suffix).is_some_and(home);
    under_home("/.gitconfig")
        || under_home("/.config/git/config")
        || (path.contains("XDG_CONFIG_HOME") && path.ends_with("/git/config"))
}

fn computed_git_path(path: &str) -> bool {
    path.contains("rev-parse")
        && (path.contains("--git-path hooks")
            || path.contains("--git-path config")
            || ((path.contains("--git-dir") || path.contains("--git-common-dir"))
                && (path.ends_with("/config") || path.contains("/hooks"))))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;

    fn blocked_with(cmd: &str, config: &CompiledConfig) -> Option<String> {
        analyze_writes(cmd, &ExecSites::parse(cmd), config)
            .block_info()
            .map(|b| b.reason.clone())
    }

    fn reason(cmd: &str) -> Option<String> {
        blocked_with(cmd, &Config::default().compile().unwrap())
    }

    #[test]
    fn test_redirects_to_hook_config_blocked() {
        for cmd in [
            r#"bash -c "echo x > \"my repo/.security-hook.toml\"""#,
            r#"echo x > \.security-hook.toml"#,
            r#"echo x > $'/Users/joe/.config/aca-safety-net/config.toml'"#,
            r#"echo x >> "${XDG_CONFIG_HOME:-$HOME/.config}/aca-safety-net/config.toml""#,
            r#"echo x &> ".security-hook.toml""#,
            r#"echo x >& .security-hook.toml"#,
            r#"bash -c "echo x > \$(realpath .security-hook.toml)""#,
        ] {
            let r = reason(cmd).unwrap_or_else(|| panic!("allowed: {cmd}"));
            assert!(r.contains("aca-safety-net config"), "{cmd}: {r}");
        }
    }

    #[test]
    fn test_redirects_to_git_config_and_hooks_blocked() {
        for cmd in [
            r#"bash -c "echo '[core]' >> \"$HOME/.gitconfig\"""#,
            r#"bash -c "echo x >> \$HOME/.gitconfig""#,
            r#"bash -c "echo x > \"my repo/.git/config\"""#,
            r#"bash -c "cat hook.sh > My\\ Repo/.git/hooks/pre-commit""#,
            r#"echo x > \.git/config"#,
            r#"echo x > \/Users/joe/.gitconfig"#,
            r#"echo x > $'/Users/joe/.gitconfig'"#,
            r#"echo x > "${XDG_CONFIG_HOME:-$HOME/.config}/git/config""#,
            r#"echo x > ~/.config/git/config"#,
            r#"echo x > repo/.git/worktrees/w/config.worktree"#,
            r#"echo x > "$(git rev-parse --git-dir)/config""#,
            r#"echo x > $(git rev-parse --git-path hooks)/pre-commit"#,
            r#"echo '[alias]' >> "$(readlink -f ~/.gitconfig)""#,
            r#"echo x >> $(realpath ~/.gitconfig)"#,
            r#"bash -c "echo x > \$(realpath .git/config)""#,
            r#"echo x > `realpath .git/hooks/pre-commit`"#,
        ] {
            let r = reason(cmd).unwrap_or_else(|| panic!("allowed: {cmd}"));
            assert!(r.contains("git hooks"), "{cmd}: {r}");
        }
    }

    #[test]
    fn test_other_redirects_allowed() {
        for cmd in [
            "echo x 2>&1 > out.txt",
            "ls >&2",
            "ls 2>&-",
            "echo x > dotfiles/.gitconfig",
            "echo x > notes/.git-config.md",
            "cat .git/config > /tmp/x",
            "git log > out; cat .git/config",
            "echo x > .git/hooks.md",
            "echo x > $F",
            "echo x > $(mktemp)",
            "git diff > \"$(git rev-parse --show-toplevel)/patch.diff\"",
        ] {
            assert_eq!(reason(cmd), None, "{cmd}");
        }
    }

    #[test]
    fn test_pipe_stages_into_a_shell_are_parsed_once_each() {
        let cmd = format!("echo 'echo a > out' > in{}", " | bash".repeat(15));
        let writes = ExecSites::parse(&cmd).write_targets().count();
        assert!(writes <= 32, "{writes} write sites for 15 stages");
    }

    #[test]
    fn test_nested_substitutions_into_a_shell_are_parsed_once_each() {
        let mut cmd = "echo a > out".to_string();
        for _ in 0..8 {
            cmd = format!("printf %s \"$({cmd})\" | sh");
        }
        let writes = ExecSites::parse(&cmd).write_targets().count();
        assert!(writes <= 16, "{writes} write sites for 8 levels");
    }

    #[test]
    fn test_flags_without_values_keep_the_destination() {
        for cmd in ["cp -f hooks .git", "mv -T x .git", "ln -f -s x .git/"] {
            let r = reason(cmd).unwrap_or_else(|| panic!("allowed: {cmd}"));
            assert!(r.contains("git hooks"), "{cmd}: {r}");
        }
        assert_eq!(reason("rsync -a -f '- .git' src/ dst/"), None);
    }

    #[test]
    fn test_git_paths_follow_the_hook_bypass_switch() {
        let mut config = Config::default();
        config.git.block_hook_bypass = false;
        let config = config.compile().unwrap();
        assert_eq!(blocked_with("echo x > .git/config", &config), None);
        assert!(blocked_with("echo x > .security-hook.toml", &config).is_some());
    }
}
