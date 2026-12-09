//! Git command analysis.

use crate::config::CompiledConfig;
use crate::decision::Decision;
use crate::shell::exec_sites::ExecSites;

/// Subcommands with checks, for the `<unknown-cmd> ... git sub` heuristic.
const SUBCOMMANDS: &[&str] = &[
    "checkout", "reset", "push", "branch", "stash", "clean", "add", "commit", "merge", "pull",
    "rebase", "am", "config",
];

/// Global options before the subcommand that take a separate value.
const GLOBAL_VALUE_FLAGS: &[&str] = &[
    "-C",
    "-c",
    "--git-dir",
    "--work-tree",
    "--namespace",
    "--config-env",
    "--attr-source",
];

/// Check every place the command would run git, including nested and
/// wrapped forms.
pub fn analyze_git(sites: &ExecSites, config: &CompiledConfig) -> Decision {
    let invocations = sites.invocations(&["git"], SUBCOMMANDS);
    if config.raw.git.block_hook_bypass {
        if removes_hook_file(sites) {
            return Decision::block(
                HOOK_BYPASS_RULE,
                "removing a git hook or changing its mode skips it (git skips a hook it can't \
                 run); let the git hooks run",
            );
        }
        if invocations.iter().any(may_run_hooks)
            && let Some(var) = hook_env_change(sites)
        {
            return Decision::block(
                HOOK_BYPASS_RULE,
                format!(
                    "{var} in a command that runs git can skip the git hooks (another \
                     global git config, or a hook framework's skip switch); let the hooks run"
                ),
            );
        }
    }
    for inv in invocations {
        let words: Vec<&str> = inv.argv.iter().map(String::as_str).collect();
        let decision = analyze_git_words(&words, config);
        if decision.is_blocked() {
            return decision;
        }
    }
    Decision::allow()
}

/// Variables git uses to find the user's global config.
const GIT_HOME_VARS: &[&str] = &["HOME", "XDG_CONFIG_HOME"];

/// Hook frameworks' switches for skipping their hooks: pre-commit (`SKIP`),
/// husky (`HUSKY`, and `HUSKY_SKIP_HOOKS` in v4), lefthook (`LEFTHOOK`,
/// `LEFTHOOK_EXCLUDE`).
const HOOK_SKIP_VARS: &[&str] = &[
    "SKIP",
    "HUSKY",
    "HUSKY_SKIP_HOOKS",
    "LEFTHOOK",
    "LEFTHOOK_EXCLUDE",
    "OVERCOMMIT_DISABLE",
    "SKIP_SIMPLE_GIT_HOOKS",
];

/// Hook frameworks' commands that remove their hooks from `.git/hooks`.
fn uninstalls_hooks(sites: &ExecSites) -> bool {
    sites
        .invocations(
            &["pre-commit", "prek", "lefthook", "overcommit", "husky"],
            &[],
        )
        .iter()
        .any(|inv| {
            inv.argv
                .iter()
                .any(|a| a == "uninstall" || a == "--uninstall")
        })
}

/// A `chmod` mode that keeps a hook runnable: one that only adds permissions
/// (`+x`, `u+x`, `a+rx`), or a numeric mode with the owner's execute bit.
fn keeps_executable(mode: &str) -> bool {
    if !mode.is_empty() && mode.chars().all(|c| c.is_ascii_digit()) {
        let digits: Vec<u32> = mode.chars().filter_map(|c| c.to_digit(8)).collect();
        return digits.len() == mode.len()
            && digits.len() >= 3
            && digits[digits.len() - 3] % 2 == 1;
    }
    // Symbolic: every part adds permissions, or sets them (`=`) leaving the
    // owner's execute bit on when it touches the owner.
    !mode.is_empty()
        && mode.split(',').all(|part| {
            let valid = |who: &str, perms: &str| {
                who.chars().all(|c| "ugoa".contains(c))
                    && perms.chars().all(|c| "rwxXst".contains(c))
            };
            if let Some((who, perms)) = part.split_once('=') {
                let owner = who.is_empty() || who.contains(['u', 'a']);
                return valid(who, perms) && (!owner || perms.contains('x'));
            }
            let (who, perms) = part.split_once('+').unwrap_or(("-", ""));
            valid(who, perms) && !perms.is_empty()
        })
}

/// The variable a command assigns (anywhere: prefixes, statements, nested
/// scripts) that changes which git hooks run, or unsets when that moves git's
/// global config. Unsetting a skip switch only turns hooks back on.
fn hook_env_change(sites: &ExecSites) -> Option<&'static str> {
    let unsets = sites.invocations(&["unset"], &[]);
    let unset = |v: &str| unsets.iter().any(|inv| inv.argv.iter().any(|a| a == v));
    GIT_HOME_VARS
        .iter()
        .copied()
        .find(|v| sites.assigns(&[v]) || unset(v))
        .or_else(|| HOOK_SKIP_VARS.iter().copied().find(|v| sites.assigns(&[v])))
}

/// Builtins that run no hooks besides the read-only ones.
const NO_HOOK_BUILTINS: &[&str] = &["init", "config", "rev-parse", "version", "remote"];

/// Whether a git invocation may run hooks: anything but a builtin known not
/// to, including aliases.
fn may_run_hooks(inv: &crate::shell::exec_sites::Invocation) -> bool {
    let words: Vec<&str> = inv.argv.iter().map(String::as_str).collect();
    let (_, subcommand, _) = split_global(&words);
    subcommand.is_some_and(|s| !READ_BUILTINS.contains(&s) && !NO_HOOK_BUILTINS.contains(&s))
}

/// A path to a repo's hooks dir or a file in it, written out or computed
/// with `git rev-parse`.
fn is_hooks_path(word: &str) -> bool {
    let w = word.trim_end_matches('/');
    if w.contains("rev-parse")
        && (w.contains("--git-path hooks")
            || ((w.contains("--git-dir") || w.contains("--git-common-dir")) && w.contains("hooks")))
    {
        return true;
    }
    let at = |i: usize| i == 0 || w.as_bytes()[i - 1] == b'/';
    w.match_indices(".git/hooks").any(|(i, _)| {
        let end = i + ".git/hooks".len();
        at(i) && (end == w.len() || w.as_bytes()[end] == b'/')
    })
}

/// A hook path that git runs: not one of the `.sample` files git installs.
fn is_live_hooks_path(word: &str) -> bool {
    is_hooks_path(word) && !word.ends_with(".sample")
}

/// `rm`, `unlink`, `trash` or a `chmod` that can make a hook unrunnable,
/// run on a live hook file or the hooks dir; or a hook framework's uninstall.
fn removes_hook_file(sites: &ExecSites) -> bool {
    let hits = sites
        .invocations(&["rm", "unlink", "trash", "chmod"], &[])
        .into_iter()
        .filter(|inv| inv.argv.iter().any(|a| is_live_hooks_path(a)));
    for inv in hits {
        if inv.name != "chmod" {
            return true;
        }
        let mode = inv.argv.iter().find(|a| {
            !a.starts_with("--")
                && !matches!(
                    a.as_str(),
                    "-R" | "-f" | "-v" | "-c" | "-h" | "-H" | "-L" | "-P"
                )
        });
        if !mode.is_some_and(|m| keeps_executable(m)) {
            return true;
        }
    }
    uninstalls_hooks(sites)
}

/// `words` are the arguments after `git`.
fn analyze_git_words(words: &[&str], config: &CompiledConfig) -> Decision {
    let (overrides, subcommand, args) = split_global(words);

    if config.raw.git.block_hook_bypass {
        let decision = hook_bypass(&overrides, subcommand, args);
        if decision.is_blocked() {
            return decision;
        }
    }

    let Some(subcommand) = subcommand else {
        return Decision::allow();
    };

    if subcommand != "add" && !config.raw.git.block_destructive {
        return Decision::allow();
    }

    match subcommand {
        "checkout" => analyze_git_checkout(args, config),
        "reset" => analyze_git_reset(args, config),
        "push" => analyze_git_push(args, config),
        "branch" => analyze_git_branch(args, config),
        "stash" => analyze_git_stash(args, config),
        "clean" => analyze_git_clean(args, config),
        "add" => analyze_git_add(args, config),
        _ => Decision::allow(),
    }
}

/// A `-c key=value` override, or a `--config-env key=VAR` one whose value is
/// read from the environment and can't be seen.
#[derive(Debug, Clone, Copy)]
struct Override<'a> {
    kv: &'a str,
    from_env: bool,
}

/// The `-c`/`--config-env` overrides, subcommand and arguments of the words
/// after `git`.
fn split_global<'w, 'a>(
    words: &'w [&'a str],
) -> (Vec<Override<'a>>, Option<&'a str>, &'w [&'a str]) {
    let mut i = 0;
    let mut overrides = Vec::new();
    while let Some(w) = words.get(i).filter(|w| w.starts_with('-')) {
        let next = words.get(i + 1).copied();
        match *w {
            "-c" => overrides.extend(next.map(|kv| Override {
                kv,
                from_env: false,
            })),
            "--config-env" => overrides.extend(next.map(|kv| Override { kv, from_env: true })),
            _ => {
                if let Some(kv) = w.strip_prefix("--config-env=") {
                    overrides.push(Override { kv, from_env: true });
                }
            }
        }
        i += if GLOBAL_VALUE_FLAGS.contains(w) { 2 } else { 1 };
    }
    let subcommand = words.get(i).copied();
    let args = words.get(i + 1..).unwrap_or_default();
    (overrides, subcommand, args)
}

/// Builtins that run no hooks and take search text as arguments. Git never
/// lets an alias shadow a builtin, so `--no-verify` here is data.
const READ_BUILTINS: &[&str] = &[
    "grep",
    "log",
    "show",
    "diff",
    "blame",
    "shortlog",
    "rev-list",
    "reflog",
    "whatchanged",
    "describe",
    "ls-files",
    "cat-file",
    "help",
    "status",
    "stash",
];

/// Commands that run hooks an agent must not route around.
const HOOK_COMMANDS: &[&str] = &["commit", "am", "merge", "pull", "push", "rebase"];

const HOOK_BYPASS_RULE: &str = "git.hook_bypass";

/// Whether a `key=value` config override, or a bare key, sets a key that
/// decides which git hooks run, or includes another config file that could.
fn is_hooks_key(kv: &str) -> bool {
    let key = kv.split('=').next().unwrap_or(kv).to_lowercase();
    key == "core.hookspath"
        || key.starts_with("hook.")
        || key == "include.path"
        || (key.starts_with("includeif.") && key.ends_with(".path"))
}

/// Whether a git alias could skip hooks: it runs a hook command (the call
/// can append `--no-verify` or `-n`, which only the alias's expansion would
/// show), or skips them itself. For a `!` alias, any git its shell runs.
fn alias_skips_hooks(value: &str) -> bool {
    // No subcommand: the call's arguments supply it.
    let git_skips = |words: &[&str]| {
        let (overrides, subcommand, args) = split_global(words);
        subcommand.is_none_or(|s| HOOK_COMMANDS.contains(&s))
            || hook_bypass(&overrides, subcommand, args).is_blocked()
    };
    if let Some(script) = value.strip_prefix('!') {
        return ExecSites::parse(script)
            .invocations(&["git"], SUBCOMMANDS)
            .iter()
            .any(|inv| {
                let words: Vec<&str> = inv.argv.iter().map(String::as_str).collect();
                git_skips(&words)
            });
    }
    let words: Vec<&str> = value.split_whitespace().collect();
    git_skips(&words)
}

fn is_alias_key(key: &str) -> bool {
    key.to_lowercase().starts_with("alias.")
}

/// Whether a `-c`/`--config-env` override can change which hooks run.
fn override_skips_hooks(o: &Override) -> bool {
    let (key, value) = o.kv.split_once('=').unwrap_or((o.kv, ""));
    is_hooks_key(key) || (is_alias_key(key) && (o.from_env || alias_skips_hooks(value)))
}

/// `--no-verify`, or an abbreviation of it. Where an abbreviation is
/// ambiguous git refuses it, so blocking it too costs nothing; `git am`
/// takes `--no-v`.
fn is_no_verify(arg: &str) -> bool {
    arg.len() >= "--no-v".len() && "--no-verify".starts_with(arg)
}

/// `--no-post-rewrite` (skips the post-rewrite hook), or an abbreviation.
fn is_no_post_rewrite(arg: &str) -> bool {
    arg.len() >= "--no-po".len() && "--no-post-rewrite".starts_with(arg)
}

/// Whether a short-option cluster turns on `flag` before any option that
/// takes a value. A `value` option takes the rest of the cluster or else the
/// next word; an `optional` one takes only the rest of the cluster.
fn short_flag(args: &[&str], flag: char, value: &str, optional: &str) -> bool {
    let mut skip_next = false;
    for a in args {
        if std::mem::take(&mut skip_next) {
            continue;
        }
        if *a == "--" {
            return false;
        }
        let Some(cluster) = a.strip_prefix('-').filter(|c| !c.starts_with('-')) else {
            continue;
        };
        for (j, c) in cluster.char_indices() {
            if c == flag {
                return true;
            }
            if optional.contains(c) {
                break;
            }
            if value.contains(c) {
                skip_next = j + c.len_utf8() == cluster.len();
                break;
            }
        }
    }
    false
}

/// Blocks git invocations that skip hooks: `--no-verify` (and `-n` where it
/// means that), `-c`/`--config-env` overrides of the hooks path or hook
/// definitions, and `git config` changes to them.
fn hook_bypass(overrides: &[Override], subcommand: Option<&str>, args: &[&str]) -> Decision {
    if let Some(o) = overrides.iter().find(|o| override_skips_hooks(o)) {
        return Decision::block(
            HOOK_BYPASS_RULE,
            format!(
                "git -c {} overrides which git hooks run; let the hooks run",
                o.kv
            ),
        );
    }
    let Some(sub) = subcommand else {
        return Decision::allow();
    };
    if sub == "config" {
        return config_hook_change(args);
    }
    // Any subcommand but a read-only builtin, which no alias can shadow: an
    // alias may expand to a hook command.
    let skips = (!READ_BUILTINS.contains(&sub) && args.iter().any(|a| is_no_verify(a)))
        || (matches!(sub, "commit" | "rebase") && args.iter().any(|a| is_no_post_rewrite(a)))
        || match sub {
            "commit" => short_flag(args, 'n', "mFcCt", "uS"),
            "am" => short_flag(args, 'n', "Cp", "S"),
            _ => false,
        };
    if skips {
        return Decision::block(
            HOOK_BYPASS_RULE,
            format!(
                "git {sub} --no-verify skips git hooks; let the hooks run and fix what they report"
            ),
        );
    }
    Decision::allow()
}

/// Read actions. They count only before the key: after it git takes them
/// as the value to write.
const CONFIG_READS: &[&str] = &[
    "--get",
    "--get-all",
    "--get-regexp",
    "--get-urlmatch",
    "--list",
    "-l",
];

/// Read subcommands, valid only as the first argument.
const CONFIG_READ_SUBCOMMANDS: &[&str] = &["get", "list"];

const CONFIG_WRITES: &[&str] = &[
    "--unset",
    "--unset-all",
    "--add",
    "--replace-all",
    "--remove-section",
    "--rename-section",
    "set",
    "unset",
    "remove-section",
    "rename-section",
];

/// `git config` options that take the next word as their value.
const CONFIG_VALUE_FLAGS: &[&str] = &[
    "-f",
    "--file",
    "--blob",
    "--type",
    "--default",
    "--comment",
    "--value",
];

/// Sections whose removal or renaming (to or from) can change which hooks run.
fn is_hook_section(name: &str) -> bool {
    let n = name.to_lowercase();
    n == "core"
        || n == "hook"
        || n == "alias"
        || n == "include"
        || n.starts_with("hook.")
        || n.starts_with("includeif")
}

/// `git config` that changes the hooks path, hook definitions, config
/// includes or aliases that skip hooks; removes or renames a section into
/// or out of those; or opens the config in an editor.
fn config_hook_change(args: &[&str]) -> Decision {
    let block = |what: &str| {
        Decision::block(
            HOOK_BYPASS_RULE,
            format!("git config {what} can turn git hooks off; ask the user to change it"),
        )
    };
    if args.iter().any(|a| matches!(*a, "-e" | "--edit" | "edit")) {
        return block("--edit");
    }
    let section_op = args.iter().any(|a| a.contains("-section"));
    if section_op && args.iter().any(|a| is_hook_section(a)) {
        return block("on the core, hook, alias or include section");
    }
    // Option words before the key, skipping the values of value options.
    let mut options = Vec::new();
    let mut first_positional = None;
    let mut key = None;
    let mut i = 0;
    while let Some(a) = args.get(i) {
        if CONFIG_VALUE_FLAGS.contains(a) {
            i += 2;
            continue;
        }
        if a.starts_with('-') {
            options.push(*a);
            i += 1;
            continue;
        }
        first_positional.get_or_insert(*a);
        if is_hooks_key(a) || is_alias_key(a) {
            key = Some(i);
            break;
        }
        i += 1;
    }
    let Some(pos) = key else {
        return Decision::allow();
    };
    let read = options.iter().any(|a| CONFIG_READS.contains(a))
        || first_positional.is_some_and(|a| CONFIG_READ_SUBCOMMANDS.contains(&a))
        || (pos + 1 == args.len()
            && !options.iter().any(|a| CONFIG_WRITES.contains(a))
            && !first_positional.is_some_and(|a| CONFIG_WRITES.contains(&a)));
    if read {
        return Decision::allow();
    }
    if is_alias_key(args[pos]) && !alias_skips_hooks(&args[pos + 1..].join(" ")) {
        return Decision::allow();
    }
    block(args[pos])
}

/// Whether a short option `-c` is given, alone or in a cluster like `-fd`.
fn has_short(args: &[&str], c: char) -> bool {
    args.iter()
        .any(|a| a.len() > 1 && a.starts_with('-') && !a.starts_with("--") && a[1..].contains(c))
}

fn analyze_git_checkout(args: &[&str], _config: &CompiledConfig) -> Decision {
    // Block: git checkout -- <paths> (discards changes)
    if args.contains(&"--") {
        return Decision::block(
            "git.checkout",
            "git checkout -- discards uncommitted changes",
        );
    }

    // Block: git checkout -f / --force
    if has_short(args, 'f') || args.contains(&"--force") {
        return Decision::block(
            "git.checkout.force",
            "git checkout --force discards uncommitted changes",
        );
    }

    Decision::allow()
}

fn analyze_git_reset(args: &[&str], _config: &CompiledConfig) -> Decision {
    // Block: git reset --hard
    if args.contains(&"--hard") {
        return Decision::block(
            "git.reset.hard",
            "git reset --hard discards all uncommitted changes",
        );
    }

    Decision::allow()
}

fn analyze_git_push(args: &[&str], config: &CompiledConfig) -> Decision {
    // Check for force push
    let is_force = args.iter().any(|a| {
        *a == "--force" || *a == "--force-with-lease" || a.starts_with("--force-with-lease=")
    }) || has_short(args, 'f');

    if !is_force {
        return Decision::allow();
    }

    // Find the branch being pushed
    // git push [remote] [branch] or git push -f origin main
    let mut remote = None;
    let mut branch = None;
    let mut skip_next = false;

    for arg in args {
        if skip_next {
            skip_next = false;
            continue;
        }
        if arg.starts_with('-') {
            // Skip option arguments
            if matches!(*arg, "-u" | "--set-upstream" | "-o" | "--push-option") {
                skip_next = true;
            }
            continue;
        }
        if remote.is_none() {
            remote = Some(*arg);
        } else if branch.is_none() {
            branch = Some(*arg);
        }
    }

    // Block force push to main/master unless explicitly allowed
    let target_branch = branch.unwrap_or("HEAD");
    let protected_branches = ["main", "master", "develop", "release"];

    // Check if branch is in allowed list
    if config
        .raw
        .git
        .force_push_allowed_branches
        .iter()
        .any(|b| b == target_branch)
    {
        return Decision::allow();
    }

    // Block protected branches
    if protected_branches.contains(&target_branch) {
        return Decision::block(
            "git.push.force",
            format!(
                "force push to protected branch '{}' is blocked",
                target_branch
            ),
        );
    }

    // Allow force push to other branches
    Decision::allow()
}

fn analyze_git_branch(args: &[&str], config: &CompiledConfig) -> Decision {
    if config.raw.git.allow_branch_force_delete {
        return Decision::allow();
    }
    // Block: git branch -D (force delete)
    let delete = has_short(args, 'd') || args.contains(&"--delete");
    let force = has_short(args, 'f') || args.contains(&"--force");
    if has_short(args, 'D') || (delete && force) {
        // Find branch name
        let branch = args.iter().find(|a| !a.starts_with('-'));
        return Decision::block(
            "git.branch.force_delete",
            format!(
                "git branch -D force-deletes branch{}",
                branch.map(|b| format!(" '{}'", b)).unwrap_or_default()
            ),
        );
    }

    Decision::allow()
}

fn analyze_git_stash(args: &[&str], _config: &CompiledConfig) -> Decision {
    if args.is_empty() {
        return Decision::allow();
    }

    match args[0] {
        "drop" => Decision::block(
            "git.stash.drop",
            "git stash drop permanently deletes stashed changes",
        ),
        "clear" => Decision::block(
            "git.stash.clear",
            "git stash clear deletes ALL stashed changes",
        ),
        _ => Decision::allow(),
    }
}

fn analyze_git_clean(args: &[&str], _config: &CompiledConfig) -> Decision {
    // git clean -f is required to actually clean, but still dangerous
    if has_short(args, 'f') || args.contains(&"--force") {
        // Extra dangerous with -d (directories) or -x (ignored files)
        if has_short(args, 'd') || has_short(args, 'x') || has_short(args, 'X') {
            return Decision::block(
                "git.clean.force",
                "git clean -fd/-fx permanently deletes untracked files/directories",
            );
        }
        return Decision::block(
            "git.clean",
            "git clean -f permanently deletes untracked files",
        );
    }

    Decision::allow()
}

fn analyze_git_add(args: &[&str], config: &CompiledConfig) -> Decision {
    if !config.raw.git.block_add_sensitive {
        return Decision::allow();
    }

    for arg in args {
        if arg.starts_with('-') {
            continue;
        }

        // Check if path matches sensitive pattern
        if let Some(pattern) = config.is_sensitive_path(arg) {
            return super::sensitive_files::sensitive_block(
                "git.add.sensitive",
                "git add on",
                pattern,
            );
        }
    }

    Decision::allow()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;

    fn test_config() -> CompiledConfig {
        Config {
            sensitive_files: vec![r"\.env\b".to_string()],
            git: crate::config::GitConfig {
                block_destructive: true,
                block_add_sensitive: true,
                force_push_allowed_branches: vec!["feature-test".to_string()],
                allow_branch_force_delete: false,
                block_hook_bypass: true,
            },
            ..Default::default()
        }
        .compile()
        .unwrap()
    }

    #[test]
    fn test_git_checkout_discard() {
        let config = test_config();
        let decision = analyze_git(&ExecSites::parse("git checkout -- file.txt"), &config);
        assert!(decision.is_blocked());
    }

    #[test]
    fn test_git_reset_hard() {
        let config = test_config();
        let decision = analyze_git(&ExecSites::parse("git reset --hard HEAD~1"), &config);
        assert!(decision.is_blocked());
    }

    #[test]
    fn test_git_push_force_main() {
        let config = test_config();
        let decision = analyze_git(&ExecSites::parse("git push -f origin main"), &config);
        assert!(decision.is_blocked());
    }

    #[test]
    fn test_git_push_force_allowed_branch() {
        let config = test_config();
        let decision = analyze_git(
            &ExecSites::parse("git push -f origin feature-test"),
            &config,
        );
        assert!(!decision.is_blocked());
    }

    #[test]
    fn test_git_branch_delete() {
        let config = test_config();
        let decision = analyze_git(&ExecSites::parse("git branch -D feature"), &config);
        assert!(decision.is_blocked());
    }

    #[test]
    fn test_block_destructive_off_allows_destructive() {
        let mut config = test_config();
        config.raw.git.block_destructive = false;
        for cmd in [
            "git branch -D feature",
            "git reset --hard HEAD~1",
            "git push -f origin main",
            "git clean -fd",
            "git stash drop",
            "git checkout -- file.txt",
        ] {
            let decision = analyze_git(&ExecSites::parse(cmd), &config);
            assert!(!decision.is_blocked(), "{cmd}");
        }
    }

    #[test]
    fn test_allow_branch_force_delete() {
        let mut config = test_config();
        config.raw.git.allow_branch_force_delete = true;
        for cmd in ["git branch -D feature", "git branch -d -f feature"] {
            let decision = analyze_git(&ExecSites::parse(cmd), &config);
            assert!(!decision.is_blocked(), "{cmd}");
        }
        let decision = analyze_git(&ExecSites::parse("git reset --hard HEAD~1"), &config);
        assert!(decision.is_blocked());
    }

    #[test]
    fn test_block_destructive_off_still_blocks_add_sensitive() {
        let mut config = test_config();
        config.raw.git.block_destructive = false;
        let decision = analyze_git(&ExecSites::parse("git add .env"), &config);
        assert!(decision.is_blocked());
    }

    #[test]
    fn test_git_stash_drop() {
        let config = test_config();
        let decision = analyze_git(&ExecSites::parse("git stash drop"), &config);
        assert!(decision.is_blocked());
    }

    #[test]
    fn test_git_add_sensitive() {
        let config = test_config();
        let decision = analyze_git(&ExecSites::parse("git add .env"), &config);
        assert!(decision.is_blocked());
    }

    #[test]
    fn test_git_add_normal() {
        let config = test_config();
        let decision = analyze_git(&ExecSites::parse("git add src/main.rs"), &config);
        assert!(!decision.is_blocked());
    }

    #[test]
    fn test_global_flags_and_nesting() {
        let config = test_config();
        for cmd in [
            "git -C repo reset --hard",
            "git -c core.x=y --no-pager reset --hard",
            "cd x\ngit reset --hard",
            "echo $(git stash clear)",
            "bash -lc 'git push --force origin main'",
            "/usr/bin/git clean -fd",
            "git push -fu origin main",
            "git branch -d -f feature",
            "git checkout -qf main",
            "G=git; $G push -f origin main",
            "G=/usr/bin/git; \"$G\" reset --hard",
        ] {
            assert!(
                analyze_git(&ExecSites::parse(cmd), &config).is_blocked(),
                "{cmd}"
            );
        }
        for cmd in [
            "git -C repo status",
            "git commit -m 'avoid git reset --hard'",
            "grep 'git push -f' notes.md",
        ] {
            assert!(
                !analyze_git(&ExecSites::parse(cmd), &config).is_blocked(),
                "{cmd}"
            );
        }
    }

    // ── Skipping git hooks ──────────────────────────────────────────────────

    fn hook_bypass(cmd: &str) -> bool {
        let d = analyze_git(&ExecSites::parse(cmd), &test_config());
        d.block_info().is_some_and(|b| b.rule == "git.hook_bypass")
    }

    #[test]
    fn test_hook_skipping_flags_blocked() {
        for cmd in [
            "git commit --no-verify -m x",
            "git commit -n -m x",
            "git commit -anm x",
            "git commit --no-veri -m x",
            "git push --no-verify origin feature",
            "git push --no-verify",
            "git merge --no-verify feature",
            "git pull --no-verify",
            "git rebase --no-verify main",
            "git am -n patch.mbox",
            "git am --no-verify patch.mbox",
            "git am --no-v patch.mbox",
            "git -C repo commit --no-verify -m x",
            "G=git; $G commit -n -m x",
            "bash -c 'git commit --no-verify -m x'",
            "git commit -u -n -m x",
            "git commit -S -n -m x",
            "git am -S -n patch.mbox",
            "git --attr-source HEAD commit --no-verify -m x",
        ] {
            assert!(hook_bypass(cmd), "{cmd}");
        }
    }

    #[test]
    fn test_hook_skips_through_aliases_and_includes_blocked() {
        for cmd in [
            "git -c alias.c='commit --no-verify' c -m x",
            "git -c alias.c='commit -n' c -m x",
            "git -c alias.c='!git commit --no-verify' c",
            "git -c alias.c='-c core.hooksPath=/x commit' c",
            "git config alias.c 'commit --no-verify'",
            "git config --global alias.c 'commit -n'",
            "git config alias.c '!git commit --no-verify'",
            "git config alias.c '!f() { git -c core.hooksPath=/x commit \"$@\"; }; f'",
            "git -c include.path=/tmp/evil.cfg commit -m x",
            "git -c includeIf.gitdir:/x/.path=/tmp/evil.cfg commit -m x",
            "git config include.path /tmp/evil.cfg",
            "git config --global includeIf.gitdir:~/src/.path /tmp/evil.cfg",
        ] {
            assert!(hook_bypass(cmd), "{cmd}");
        }
        for cmd in [
            "git -c alias.st=status st",
            "git config alias.st status",
            "git config alias.c",
        ] {
            assert!(!hook_bypass(cmd), "{cmd}");
        }
    }

    #[test]
    fn test_second_review_hook_skips_blocked() {
        for cmd in [
            "git config --comment list core.hooksPath /dev/null",
            "git config --rename-section evil alias",
            "git config --rename-section evil include",
            "git config rename-section evil includeIf.gitdir:/x/",
            "git -c alias.c=commit c --no-verify -m x",
            "git -c alias.c=commit c -n -m x",
            "git config alias.c commit",
            "git config --global alias.p 'push origin'",
            "git --config-env=alias.c=FOO c -m x",
            "git --config-env alias.c=FOO c -m x",
            "git c --no-verify -m x",
        ] {
            assert!(hook_bypass(cmd), "{cmd}");
        }
        for cmd in [
            "git config --comment note user.name x",
            "git config --rename-section old new",
            "git config alias.lg 'log --oneline'",
            "git lg -n 5",
            "git grep -n -e --no-verify",
            "git grep -- --no-verify",
            "git log -S --no-verify",
            "git log --grep --no-verify",
            "git show HEAD -- --no-verify",
        ] {
            assert!(!hook_bypass(cmd), "{cmd}");
        }
    }

    #[test]
    fn test_fourth_review_hook_skips_blocked() {
        for cmd in [
            "SKIP=lint git commit -m x",
            "HUSKY=0 git commit -m x",
            "HUSKY_SKIP_HOOKS=1 git commit -m x",
            "LEFTHOOK=0 git push",
            "LEFTHOOK_EXCLUDE=lint git commit -m x",
            "export HUSKY=0; git commit -m x",
            "sudo HOME=/tmp/h git commit -m x",
            "chmod -x .git/hooks/pre-commit",
            "rm .git/hooks/pre-commit",
            "rm -rf .git/hooks",
            "sudo rm -f repo/.git/hooks/pre-push",
            "unlink .git/hooks/commit-msg",
        ] {
            assert!(hook_bypass(cmd), "{cmd}");
        }
        for cmd in [
            "chmod +x build.sh && ls .git/hooks",
            "rm -f out.log; cat .git/hooks/pre-commit",
            "rm -rf .git/hooks-backup",
            "git commit -m 'fix: rm stale .git/hooks docs'",
            "HOME=/tmp/h git status",
            "export HOME=/tmp/t && git init -q r",
            "HUSKY=0 npm ci",
            "SKIP=1 make && git log -n 1",
        ] {
            assert!(!hook_bypass(cmd), "{cmd}");
        }
    }

    #[test]
    fn test_sixth_review_cases() {
        for cmd in [
            "chmod 644 .git/hooks/pre-commit",
            "chmod 0644 .git/hooks/pre-commit",
            "chmod -R 644 .git/hooks",
            "trash .git/hooks/pre-commit",
            "npx husky uninstall",
            "prek uninstall",
            "git -c alias.g='!git' g commit -n -m x",
            "SKIP_SIMPLE_GIT_HOOKS=1 git commit -m x",
            "chmod a=r .git/hooks/pre-commit",
        ] {
            assert!(hook_bypass(cmd), "{cmd}");
        }
        for cmd in [
            "chmod a=rwx .git/hooks/pre-commit",
            "chmod u=rwx,go=rx .git/hooks/pre-commit",
            "unset SKIP; git commit -m x",
            "git stash push --no-verify",
        ] {
            assert!(!hook_bypass(cmd), "{cmd}");
        }
        for cmd in [
            "chmod 755 .git/hooks/pre-commit",
            "chmod -R 755 .git/hooks",
            "chmod --recursive +x .git/hooks",
            "chmod 0700 .git/hooks/pre-push",
            "rm -f .git/hooks/*.sample",
            "rm .git/hooks/pre-commit.sample",
        ] {
            assert!(!hook_bypass(cmd), "{cmd}");
        }
    }

    #[test]
    fn test_config_values_named_like_read_subcommands_are_writes() {
        for cmd in [
            "git config core.hooksPath list",
            "git config core.hooksPath get",
            "git config --global core.hooksPath -l",
            "git config core.hooksPath --get",
        ] {
            assert!(hook_bypass(cmd), "{cmd}");
        }
    }

    #[test]
    fn test_hook_config_overrides_blocked() {
        for cmd in [
            "git -c core.hooksPath=/dev/null commit -m x",
            "git -c core.hookspath= push",
            "git -c CORE.HOOKSPATH=x commit -m x",
            "git -c hook.lint.command=true commit -m x",
            "git --config-env=core.hooksPath=EMPTY commit -m x",
            "git --config-env core.hooksPath=EMPTY commit -m x",
            "git config core.hooksPath /tmp/none",
            "git config --global core.hooksPath /tmp/none",
            "git config --unset core.hooksPath",
            "git config --global --unset-all core.hooksPath",
            "git config set core.hooksPath /tmp/none",
            "git config unset --global core.hooksPath",
            "git config hook.lint.command true",
        ] {
            assert!(hook_bypass(cmd), "{cmd}");
        }
    }

    #[test]
    fn test_hook_respecting_commands_allowed() {
        for cmd in [
            "git commit -m 'skip with --no-verify? no'",
            "git commit -mn",
            "git commit -v -m x",
            "git push -n origin feature",
            "git push --dry-run origin feature",
            "git merge --no-verify-signatures feature",
            "git config core.hooksPath",
            "git config --get core.hooksPath",
            "git config get core.hooksPath",
            "git config --list",
            "git config user.name x",
            "git -c user.name=x commit -m y",
            "git log -n 3",
            "git commit -uall -m x",
            "git commit -Skey -m x",
            "git --attr-source HEAD log -n 3",
        ] {
            assert!(!hook_bypass(cmd), "{cmd}");
        }
    }

    #[test]
    fn test_hook_bypass_check_can_be_turned_off() {
        let mut config = Config::default();
        config.git.block_hook_bypass = false;
        let config = config.compile().unwrap();
        let d = analyze_git(&ExecSites::parse("git commit -n -m x"), &config);
        assert!(!d.is_blocked());
    }
}
