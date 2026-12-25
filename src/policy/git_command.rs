//! Reads the command line of `git`: what it changes, and which commands it hands to a shell.

use std::borrow::Cow;

use super::inline_code::{has_short_flag, is_long_option, short_flag_cluster};

/// Subcommands that change the working tree, the index or the objects. Two of them at the same time
/// would compete for the lock of the index.
const MUTATING_SUBCOMMANDS: &[&str] = &[
    "add",
    "am",
    "apply",
    "checkout",
    "cherry-pick",
    "clean",
    "clone",
    "commit",
    "fetch",
    "gc",
    "init",
    "merge",
    "mv",
    "pull",
    "push",
    "rebase",
    "reset",
    "restore",
    "revert",
    "rm",
    "stash",
    "submodule",
    "switch",
    "worktree",
];

/// Options before the subcommand that take the next argument as their value.
const VALUE_OPTIONS: &[&str] = &[
    "-C",
    "-c",
    "--attr-source",
    "--config-env",
    "--git-dir",
    "--namespace",
    "--super-prefix",
    "--work-tree",
];

/// Split the arguments into the options of `git` itself, with their values, and the subcommand with
/// its arguments.
pub(super) fn split_options(args: &[String]) -> (Vec<(&str, &str)>, &[String]) {
    let mut options = Vec::new();
    let mut rest = args;
    while let Some((arg, after)) = rest.split_first().filter(|(arg, _)| arg.starts_with('-')) {
        rest = after;
        if VALUE_OPTIONS.contains(&arg.as_str()) {
            if let Some((value, after)) = rest.split_first() {
                options.push((arg.as_str(), value.as_str()));
                rest = after;
            }
        } else {
            options.push(arg.split_once('=').unwrap_or((arg, "")));
        }
    }
    (options, rest)
}

pub(super) fn is_mutating_git_command(args: &[String]) -> bool {
    let (_, command) = split_options(args);
    command
        .first()
        .is_some_and(|name| MUTATING_SUBCOMMANDS.contains(&name.as_str()))
}

/// Whether the command is a `git clean` that deletes files. A setting can make `-f` needless.
pub(super) fn deletes_untracked_files(args: &[String]) -> bool {
    let (_, command) = split_options(args);
    command.split_first().is_some_and(|(name, rest)| {
        name == "clean"
            && !has_short_flag(rest, 'n', &['e'])
            && !rest.iter().any(|arg| is_long_option(arg, "--dry-run"))
    })
}

/// The command of `git rebase -x command`, `-ix command` or `--exec=command`, where `arg` is the
/// option and `next` follows it.
fn rebase_command(arg: &str, next: Option<&String>) -> Option<String> {
    let attached = if is_long_option(arg, "--exec") {
        arg.split_once('=').map_or("", |(_, command)| command)
    } else {
        // In `-Xx` and `-sx`, the letter is a part of the value of the first option.
        let (before, attached) = short_flag_cluster(arg)?.split_once('x')?;
        if before.contains(['C', 'S', 'X', 'r', 's']) {
            return None;
        }
        attached
    };
    if attached.is_empty() {
        next.cloned()
    } else {
        Some(attached.to_owned())
    }
}

/// Write the words as a command line, with quotes where a word would not stay one, as in
/// `sh -c 'rm x'`. The first word can be a command line itself.
fn join_words<'a>(words: impl Iterator<Item = &'a String>) -> String {
    let needs_quotes = |ch: char| ch.is_whitespace() || "'\"\\`#;|&<>()".contains(ch);
    let words: Vec<Cow<'_, str>> = words
        .enumerate()
        .map(|(idx, word)| {
            if idx > 0 && (word.is_empty() || word.contains(needs_quotes)) {
                format!("'{}'", word.replace('\'', r"'\''")).into()
            } else {
                word.into()
            }
        })
        .collect();
    words.join(" ")
}

/// Whether a setting comes from an environment variable, so that its value is not known here.
pub(super) fn has_hidden_setting(args: &[String]) -> bool {
    let (options, _) = split_options(args);
    options.iter().any(|(name, _)| *name == "--config-env")
}

/// Texts in the arguments that `git` runs as commands: aliases, pagers and other settings of
/// `git -c`, and the commands of `submodule foreach`, `bisect run` and `rebase --exec`.
///
/// Every value of `-c` is one of them, because many settings of Git name a program.
pub(super) fn embedded_commands(args: &[String]) -> Vec<String> {
    let (options, command) = split_options(args);
    // An alias begins with `!` if it runs a shell.
    let mut commands: Vec<String> = options
        .iter()
        .filter(|(name, _)| *name == "-c")
        .filter_map(|(_, setting)| setting.split_once('='))
        .map(|(_, value)| value.trim_start_matches('!').to_owned())
        .collect();
    let Some((name, rest)) = command.split_first() else {
        return commands;
    };
    let runner = match name.as_str() {
        "submodule" => "foreach",
        "bisect" => "run",
        "rebase" => {
            for (idx, arg) in rest.iter().enumerate() {
                commands.extend(rebase_command(arg, rest.get(idx + 1)));
            }
            return commands;
        }
        _ => return commands,
    };
    let is_option = |arg: &&String| arg.starts_with('-');
    let mut words = rest.iter().skip_while(is_option);
    if words.next().is_some_and(|action| action == runner) {
        commands.push(join_words(words.skip_while(is_option)));
    }
    commands
}

/// Expand inline `git -c alias.<name>=<subcmd>` definitions (without leading `!`, which Git runs
/// as a Git subcommand rather than via a shell) into `git <subcmd> ...` command lines so policy
/// guards inspect aliased destructive Git commands (e.g. `git -c alias.p='push --force' p`).
pub(super) fn alias_expansions(args: &[String]) -> Vec<String> {
    let (options, command) = split_options(args);
    let invoked = command.first().map(String::as_str);
    let rest_joined = command
        .get(1..)
        .filter(|tail| !tail.is_empty())
        .map(|tail| join_words(tail.iter()));
    let mut expanded = Vec::new();
    for &(opt, setting) in &options {
        if opt != "-c" {
            continue;
        }
        let Some((key, raw_value)) = setting.split_once('=') else {
            continue;
        };
        let Some(alias_name) = key
            .get(..6)
            .filter(|prefix| prefix.eq_ignore_ascii_case("alias."))
            .and_then(|_| key.get(6..))
            .filter(|name| !name.is_empty())
        else {
            continue;
        };
        let value = raw_value.trim();
        if value.is_empty() || value.starts_with('!') {
            continue;
        }
        if invoked.is_some_and(|sub| sub.eq_ignore_ascii_case(alias_name)) {
            if let Some(tail) = &rest_joined {
                expanded.push(format!("git {value} {tail}"));
            } else {
                expanded.push(format!("git {value}"));
            }
        } else {
            expanded.push(format!("git {value}"));
        }
    }
    expanded
}
