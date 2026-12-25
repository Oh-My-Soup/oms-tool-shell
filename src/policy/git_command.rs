//! Reads the command line of `git`: what it changes, and which commands it hands to a shell.

use super::{
    inline_code::{is_dry_run, is_long_option, join_words, short_flag_cluster},
    structure_scan::PayloadSource,
};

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
    let takes_value = |option: &str| is_long_option(option, "--exclude");
    command
        .split_first()
        .is_some_and(|(name, rest)| name == "clean" && !is_dry_run(rest, &['e'], takes_value))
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

/// Whether a setting comes from an environment variable, so that its value is not known here.
pub(super) fn has_hidden_setting(args: &[String]) -> bool {
    let (options, _) = split_options(args);
    options.iter().any(|(name, _)| *name == "--config-env")
}

/// Texts in the arguments that `git` runs as commands: aliases, pagers and other settings of
/// `git -c`, and the commands of `submodule foreach`, `bisect run` and `rebase --exec`.
///
/// Every value of `-c` is one of them, because many settings of Git name a program. It is only
/// sure to be a command if it is an alias that begins with `!`, and not a name such as `O'Brien`.
pub(super) fn embedded_commands(args: &[String]) -> Vec<(String, PayloadSource)> {
    let (options, command) = split_options(args);
    let mut commands: Vec<(String, PayloadSource)> = options
        .iter()
        .filter(|(name, _)| *name == "-c")
        .filter_map(|(_, setting)| setting.split_once('='))
        .map(|(_, value)| match value.strip_prefix('!') {
            Some(code) => (code.to_owned(), PayloadSource::Commands),
            None => (value.to_owned(), PayloadSource::Input),
        })
        .collect();
    let Some((name, rest)) = command.split_first() else {
        return commands;
    };
    let runner = match name.as_str() {
        "submodule" => "foreach",
        "bisect" => "run",
        "rebase" => {
            for (idx, arg) in rest.iter().enumerate() {
                let code = rebase_command(arg, rest.get(idx + 1));
                commands.extend(code.map(|code| (code, PayloadSource::Commands)));
            }
            return commands;
        }
        _ => return commands,
    };
    let is_option = |arg: &&String| arg.starts_with('-');
    let mut words = rest.iter().skip_while(is_option);
    if words.next().is_some_and(|action| action == runner) {
        let code = join_words(words.skip_while(is_option).map(String::as_str));
        commands.push((code, PayloadSource::Commands));
    }
    commands
}

/// The name and the value of a setting such as `alias.p=push` that gives another name to a
/// subcommand. An alias that begins with `!` runs a shell instead.
fn subcommand_alias(setting: &str) -> Option<(&str, &str)> {
    let (key, value) = setting.split_once('=')?;
    let (section, name) = key.split_once('.')?;
    let value = value.trim();
    let is_alias = section.eq_ignore_ascii_case("alias") && !name.is_empty();
    (is_alias && !value.is_empty() && !value.starts_with('!')).then_some((name, value))
}

/// Expand inline `git -c alias.<name>=<subcmd>` definitions (without leading `!`, which Git runs
/// as a Git subcommand rather than via a shell) into `git <subcmd> ...` command lines so policy
/// guards inspect aliased destructive Git commands (e.g. `git -c alias.p='push --force' p`).
pub(super) fn alias_expansions(args: &[String]) -> Vec<String> {
    let (options, command) = split_options(args);
    let settings = options.iter().filter(|(name, _)| *name == "-c");
    let mut expanded = Vec::new();
    for (_, setting) in settings.clone() {
        let Some((name, value)) = subcommand_alias(setting) else {
            continue;
        };
        let Some((_, rest)) = command
            .split_first()
            .filter(|(invoked, _)| invoked.eq_ignore_ascii_case(name))
        else {
            expanded.push(format!("git {value}"));
            continue;
        };

        // The alias can begin with another one, but Git refuses to use the same one again.
        let others = settings
            .clone()
            .map(|(_, other)| *other)
            .filter(|other| {
                subcommand_alias(other).is_some_and(|(other, _)| !other.eq_ignore_ascii_case(name))
            })
            .flat_map(|other| ["-c", other]);
        let prefix = join_words(["git"].into_iter().chain(others));
        let prefix = format!("{prefix} {value}");
        let words = [prefix.as_str()]
            .into_iter()
            .chain(rest.iter().map(String::as_str));
        expanded.push(join_words(words));
    }
    expanded
}
