//! Find the places where a shell command would execute a given tool.
//!
//! [`ExecSites::parse`] walks the command once, recursing into substitutions,
//! `bash -c` strings, wrappers (`sudo`, `xargs`, `find -exec`, ...) and
//! executed option values. [`ExecSites::invocations`] then reports every
//! site where one of the given tool names would run. A name that only
//! appears as data (`grep mise`, `cat src/rules/env.rs`) is not a site.
//!
//! Parsing fails closed: text that can't be parsed is searched for the name
//! anywhere.

mod commands;
mod parser;
mod pattern;

use std::collections::HashMap;

use pattern::{
    InterpKind, contains_name, expand_braces, glob_match, has_exec_primitive, has_literal,
};

/// Commands whose arguments are data. The adjacency heuristic skips them.
const DATA_COMMANDS: &[&str] = &[
    "echo", "printf", "grep", "egrep", "fgrep", "rg", "ag", "ack", "ls", "cat", "head", "tail",
    "wc",
];

/// A quote-removed shell word.
#[derive(Debug, Clone, Default)]
struct Word {
    /// Text after quote removal. Parameter expansions and substitutions are kept verbatim.
    text: String,
    /// Contains a parameter expansion or substitution.
    dynamic: bool,
    /// Contains an unquoted glob character.
    glob: bool,
    /// Contains an unquoted brace group.
    brace: bool,
    /// Contains any quoting or escaping.
    quoted: bool,
    /// Sources of the `$(...)`, backtick and `<(...)` substitutions in the word.
    subs: Vec<String>,
    /// Byte offset in `text` where the value of a `NAME=value` assignment starts.
    assign: Option<usize>,
}

impl Word {
    fn literal(&self) -> bool {
        !self.dynamic && !self.glob && !self.brace
    }

    fn assign_value(&self) -> Option<&str> {
        self.assign.map(|i| &self.text[i..])
    }

    /// The variable name and value of a `NAME=value` or `NAME+=value` word.
    fn assignment(&self) -> Option<(String, Word)> {
        let i = self.assign?;
        let name = self.text[..i - 1].trim_end_matches('+');
        let name = name.split('[').next().unwrap_or(name);
        let value = Word {
            text: self.text[i..].to_string(),
            subs: self.subs.clone(),
            assign: None,
            ..self.clone()
        };
        Some((name.to_string(), value))
    }

    /// The variable named by a word that is only `$NAME` or `${NAME}`.
    fn var_ref(&self) -> Option<&str> {
        let rest = self.text.strip_prefix('$')?;
        let name = match rest.strip_prefix('{') {
            Some(inner) => inner.strip_suffix('}')?,
            None => rest,
        };
        let mut chars = name.chars();
        let valid = matches!(chars.next(), Some(c) if c.is_ascii_alphabetic() || c == '_')
            && chars.all(|c| c.is_ascii_alphanumeric() || c == '_');
        valid.then_some(name)
    }
}

#[derive(Debug, Clone)]
enum Site {
    /// A simple command. `argv[0]` is in command position. `open` means
    /// more arguments are appended at runtime (`xargs`, `find -exec`).
    Command {
        argv: Vec<Word>,
        adjacency: bool,
        open: bool,
    },
    /// A word that runs as a program if it names the tool (wrapper operands).
    Exact(Word),
    /// Text that runs the tool if the name appears in it (package specs, opaque code).
    Anywhere(String),
    /// Interpreter code that runs the tool if it names it and can start a process.
    Interp(String, InterpKind),
    /// A value assigned to a shell variable, for resolving `$NAME` in command position.
    Assign { name: String, value: Word },
    /// The target of a redirect that writes a file.
    Write(Word),
}

/// One place where a tool would run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Invocation {
    /// Which of the requested names matched.
    pub name: String,
    /// The word after the tool, for choosing a block reason.
    pub captured: Option<String>,
    /// The subcommand, only when it is plainly written and certain. Used for allowlists.
    pub clean: Option<String>,
    /// The words after the tool when it is a plain command word; `None` for
    /// other sites. A word is `None` when it isn't literal (`$x`, globs).
    pub args: Option<Vec<Option<String>>>,
    /// Best-effort words after the tool for every kind of site, verbatim.
    /// Empty for [`SiteKind::Exact`].
    pub argv: Vec<String>,
    /// What kind of site matched.
    pub kind: SiteKind,
    /// More arguments are appended at runtime, so `argv` is incomplete.
    pub open: bool,
}

/// How certain the words of an [`Invocation`] are.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SiteKind {
    /// A simple command with the tool in command position.
    Command,
    /// `<unknown-cmd> ... tool sub`: the tool appears among another command's arguments.
    Adjacent,
    /// Opaque text (code strings, unparseable input); words are split heuristically.
    Opaque,
    /// A word run as a program whose arguments can't be seen.
    Exact,
}

/// The execution sites of one shell command.
#[derive(Debug, Clone)]
pub struct ExecSites {
    sites: Vec<Site>,
}

impl ExecSites {
    /// Parse a command. Runs once with `#` comments and once treating `#` as
    /// text, so a misjudged comment can't hide a command.
    pub fn parse(raw: &str) -> Self {
        let mut sites = Vec::new();
        parser::parse_script_into(raw, 0, true, &mut sites);
        parser::parse_script_into(raw, 0, false, &mut sites);
        ExecSites { sites }
    }

    /// The quote-removed targets of every redirect that writes a file,
    /// including those in nested scripts. Expansions are kept verbatim.
    pub fn write_targets(&self) -> impl Iterator<Item = &str> {
        self.sites.iter().filter_map(|s| match s {
            Site::Write(w) => Some(w.text.as_str()),
            _ => None,
        })
    }

    /// Whether the command assigns any of the variables `names`.
    pub fn assigns(&self, names: &[&str]) -> bool {
        self.sites
            .iter()
            .any(|s| matches!(s, Site::Assign { name, .. } if names.contains(&name.as_str())))
    }

    /// Every site where one of `names` would run. `subcommands` are the
    /// tool's known subcommands, used to spot `<unknown-cmd> ... tool sub`.
    pub fn invocations(&self, names: &[&str], subcommands: &[&str]) -> Vec<Invocation> {
        let mut assigned: HashMap<&str, Vec<&Word>> = HashMap::new();
        for site in &self.sites {
            if let Site::Assign { name, value } = site {
                assigned.entry(name.as_str()).or_default().push(value);
            }
        }
        let mut out = Vec::new();
        for site in &self.sites {
            for &name in names {
                match_site(site, name, subcommands, &mut out);
                if let Site::Command {
                    argv,
                    adjacency,
                    open,
                } = site
                {
                    for resolved in resolve_command_word(argv, &assigned) {
                        let site = Site::Command {
                            argv: resolved,
                            adjacency: *adjacency,
                            open: *open,
                        };
                        match_site(&site, name, subcommands, &mut out);
                    }
                }
            }
        }
        let mut unique: Vec<Invocation> = Vec::with_capacity(out.len());
        for inv in out {
            if !unique.contains(&inv) {
                unique.push(inv);
            }
        }
        unique
    }
}

/// The argv a command would have with its `$NAME` command word replaced by
/// each value assigned to NAME anywhere in the command. An unquoted
/// reference is split into words, as the shell would.
fn resolve_command_word(argv: &[Word], assigned: &HashMap<&str, Vec<&Word>>) -> Vec<Vec<Word>> {
    let Some(values) = argv[0].var_ref().and_then(|v| assigned.get(v)) else {
        return Vec::new();
    };
    values
        .iter()
        .filter_map(|value| {
            let head: Vec<Word> = if argv[0].quoted {
                vec![(*value).clone()]
            } else {
                value
                    .text
                    .split_whitespace()
                    .map(|t| Word {
                        text: t.to_string(),
                        ..(*value).clone()
                    })
                    .collect()
            };
            (!head.is_empty()).then(|| head.into_iter().chain(argv[1..].iter().cloned()).collect())
        })
        .collect()
}

fn match_site(site: &Site, name: &str, subcommands: &[&str], out: &mut Vec<Invocation>) {
    let hit = |captured: Option<String>, kind: SiteKind, argv: Vec<String>| Invocation {
        name: name.to_string(),
        captured,
        clean: None,
        args: None,
        argv,
        kind,
        open: false,
    };
    match site {
        Site::Command {
            argv,
            adjacency,
            open,
        } => {
            if word_matches(&argv[0], name) {
                let next = argv.get(1).filter(|w| !w.text.starts_with('-'));
                let captured = next.map(|w| w.text.clone());
                let clean = next
                    .filter(|w| argv[0].literal() && w.literal())
                    .map(|w| w.text.clone());
                let args = argv[0].literal().then(|| {
                    argv[1..]
                        .iter()
                        .map(|w| w.literal().then(|| w.text.clone()))
                        .collect()
                });
                out.push(Invocation {
                    clean,
                    args,
                    open: *open,
                    ..hit(
                        captured,
                        SiteKind::Command,
                        argv[1..].iter().map(|w| w.text.clone()).collect(),
                    )
                });
            }
            if *adjacency && !subcommands.is_empty() {
                for (i, pair) in argv[1..].windows(2).enumerate() {
                    if word_matches(&pair[0], name)
                        && pair[1].literal()
                        && subcommands.contains(&pair[1].text.as_str())
                    {
                        out.push(hit(
                            Some(pair[1].text.clone()),
                            SiteKind::Adjacent,
                            argv[i + 2..].iter().map(|w| w.text.clone()).collect(),
                        ));
                    }
                }
            }
        }
        Site::Exact(word) => {
            if word_matches(word, name) {
                out.push(hit(None, SiteKind::Exact, Vec::new()));
            }
        }
        Site::Anywhere(text) => {
            if contains_name(text, name) {
                push_opaque(text, name, &hit, out);
            }
        }
        Site::Interp(code, kind) => {
            if contains_name(code, name) && has_exec_primitive(code, *kind) {
                push_opaque(code, name, &hit, out);
            }
        }
        Site::Assign { .. } | Site::Write(_) => {}
    }
}

/// Upper bound on the words kept after a name found in opaque text.
const MAX_OPAQUE_WORDS: usize = 32;

/// One invocation per occurrence of `name` in opaque text, with the words
/// that follow it. When the name only appears inside a word (an image like
/// `amazon/aws-cli`), its arguments can't be known, so the site is
/// [`SiteKind::Exact`]. Always at least one, so a match is never dropped.
fn push_opaque(
    text: &str,
    name: &str,
    hit: &dyn Fn(Option<String>, SiteKind, Vec<String>) -> Invocation,
    out: &mut Vec<Invocation>,
) {
    let words = opaque_words(text);
    let mut found = false;
    for (i, w) in words.iter().enumerate() {
        if normalize_command_name(w) == name {
            let argv: Vec<String> = words[i + 1..]
                .iter()
                .take(MAX_OPAQUE_WORDS)
                .cloned()
                .collect();
            let captured = argv.first().filter(|w| !w.starts_with('-')).cloned();
            out.push(hit(captured, SiteKind::Opaque, argv));
            found = true;
        }
    }
    if !found {
        out.push(hit(None, SiteKind::Exact, Vec::new()));
    }
}

/// Split opaque text into word-like runs, dropping quotes, brackets and
/// separators, so `["gcloud", "auth"]` and `gcloud auth` read the same.
fn opaque_words(text: &str) -> Vec<String> {
    text.split(|c: char| !(c.is_alphanumeric() || "-_:./=@{}%+~".contains(c)))
        .filter(|w| !w.is_empty())
        .map(str::to_string)
        .collect()
}

/// Whether `word`, in command position, could resolve to the program `name`.
fn word_matches(word: &Word, name: &str) -> bool {
    if word.dynamic {
        if let Some(base) = literal_basename(&word.text) {
            return name_matches(word, base, name);
        }
        if contains_name(&word.text, name) {
            return true;
        }
    }
    let candidates = if word.brace {
        expand_braces(&word.text)
    } else {
        vec![word.text.clone()]
    };
    candidates.iter().any(|c| name_matches(word, c, name))
}

fn name_matches(word: &Word, candidate: &str, name: &str) -> bool {
    let n = normalize_command_name(candidate);
    if word.glob {
        has_literal(&n) && glob_match(&n, name)
    } else {
        n == name
    }
}

/// The literal last path component of a word whose expansions all come
/// before its last `/` (`$HOME/bin/bun`): the program name, whatever they
/// expand to. `None` when an expansion may hold the last component.
fn literal_basename(text: &str) -> Option<&str> {
    let (_, base) = text.rsplit_once('/')?;
    let plain = !base.is_empty()
        && base
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "._+-@".contains(c));
    plain.then_some(base)
}

/// Reduce a quote-removed command word to the name the shell resolves.
///
/// Lowercases (macOS filesystems are case-insensitive), drops the zsh `=`
/// path-expansion prefix, and strips any directory prefix.
pub fn normalize_command_name(word: &str) -> String {
    let word = word.strip_prefix('=').unwrap_or(word);
    let base = word.rsplit('/').next().unwrap_or(word);
    base.to_lowercase()
}

#[cfg(test)]
mod tests;
