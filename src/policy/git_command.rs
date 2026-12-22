//! Reads the command line of `git`: what it changes, and which commands it hands to a shell.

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
fn split_options(args: &[String]) -> (Vec<(&str, &str)>, &[String]) {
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
                if let Some(command) = arg.strip_prefix("--exec=") {
                    commands.push(command.to_owned());
                } else if arg == "-x" || arg == "--exec" {
                    commands.extend(rest.get(idx + 1).cloned());
                }
            }
            return commands;
        }
        _ => return commands,
    };
    let is_option = |arg: &&String| arg.starts_with('-');
    let mut words = rest.iter().skip_while(is_option);
    if words.next().is_some_and(|action| action == runner) {
        let command: Vec<&str> = words.skip_while(is_option).map(String::as_str).collect();
        commands.push(command.join(" "));
    }
    commands
}
