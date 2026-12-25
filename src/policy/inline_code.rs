//! Finds inline code passed to a shell or script interpreter, as in `sh -c` and `perl -e`.

use std::borrow::Cow;

use super::{
    host_system::HostSystem,
    launcher::{is_python_bin, is_stdin_path, without_version},
};

/// Code given to `sh -c`.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum ShellCodeArg<'a> {
    Code(&'a str),
    Missing,
}

/// Find the code of `sh -c`. It is the first argument after all options, as in
/// `bash -c -x 'code'` and `bash -ceo pipefail 'code'`.
pub(super) fn find_shell_c_payload(args: &[String]) -> Option<ShellCodeArg<'_>> {
    let mut has_flag = false;
    let mut idx = 0usize;
    while let Some(arg) = args
        .get(idx)
        .filter(|arg| arg.starts_with(['-', '+']) && arg.len() > 1)
    {
        idx += 1;
        if arg == "--" {
            break;
        }
        if let Some(code) = arg
            .strip_prefix("--command=")
            .or_else(|| arg.strip_prefix("--commands="))
        {
            return Some(ShellCodeArg::Code(code));
        }
        let skip_values = if arg.starts_with("--") {
            has_flag |= matches!(arg.as_str(), "--command" | "--commands");
            usize::from(matches!(arg.as_str(), "--rcfile" | "--init-file"))
        } else {
            // `+c` works like `-c`.
            let flags = arg.get(1..).unwrap_or_default();
            has_flag |= flags.contains('c');
            flags.matches(['o', 'O']).count()
        };
        idx = idx.saturating_add(skip_values);
    }
    has_flag.then(|| {
        args.get(idx)
            .map_or(ShellCodeArg::Missing, |code| ShellCodeArg::Code(code))
    })
}

/// Whether a POSIX shell invocation reads commands from standard input, accounting for
/// value-taking options (`-o`, `-O`, `--rcfile`, `--init-file`), `-c`/`--command`, `-s`,
/// `-`, and the paths of the standard input such as `/dev/stdin`.
pub(super) fn shell_reads_program_from_stdin(args: &[String]) -> bool {
    let mut has_s = false;
    let mut idx = 0usize;
    while let Some(arg) = args
        .get(idx)
        .filter(|arg| arg.starts_with(['-', '+']) && arg.len() > 1)
    {
        idx = idx.saturating_add(1);
        if arg == "--" {
            break;
        }
        if arg.starts_with("--command=")
            || arg.starts_with("--commands=")
            || matches!(arg.as_str(), "--command" | "--commands")
        {
            return false;
        }
        let skip_values = if arg.starts_with("--") {
            usize::from(matches!(arg.as_str(), "--rcfile" | "--init-file"))
        } else {
            let flags = arg.get(1..).unwrap_or_default();
            if flags.contains('c') {
                return false;
            }
            has_s |= flags.contains('s');
            flags.matches(['o', 'O']).count()
        };
        idx = idx.saturating_add(skip_values);
    }
    if has_s {
        return true;
    }
    match args.get(idx).map(String::as_str) {
        None | Some("-") => true,
        Some(path) => is_stdin_path(path),
    }
}

/// Options of a program that can take a command line, as `su` does with `-c`.
struct CommandOptions {
    /// Long names of `-c`.
    command_names: &'static [&'static str],
    /// Other short options that take a value.
    short_values: &'static [char],
    /// Other long options that take a value.
    long_values: &'static [&'static str],
}

const SU_OPTIONS: CommandOptions = CommandOptions {
    command_names: &["--command", "--session-command"],
    short_values: &['s', 'g', 'G', 'w', 'u', 'C', 't'],
    long_values: &[
        "--shell",
        "--group",
        "--supp-group",
        "--whitelist-environment",
        "--user",
    ],
};

const SCRIPT_OPTIONS: CommandOptions = CommandOptions {
    command_names: &["--command"],
    short_values: &['B', 'E', 'I', 'O', 'T', 'm', 'o'],
    long_values: &[
        "--echo",
        "--log-in",
        "--log-io",
        "--log-out",
        "--log-timing",
        "--logging-format",
        "--output-limit",
    ],
};

/// Where the value of an option is.
enum OptionValue<'a> {
    None,
    Attached(&'a str),
    Next,
}

impl CommandOptions {
    /// Whether `arg` is `-c`, and where its value is.
    fn read<'a>(&self, arg: &'a str) -> (bool, OptionValue<'a>) {
        let Some(cluster) = short_flag_cluster(arg) else {
            return self.read_long(arg);
        };

        let takes_value = |flag: char| flag == 'c' || self.short_values.contains(&flag);
        let Some((position, flag)) = cluster.char_indices().find(|(_, flag)| takes_value(*flag))
        else {
            return (false, OptionValue::None);
        };
        let value = match cluster.get(position.saturating_add(flag.len_utf8())..) {
            None | Some("") => OptionValue::Next,
            Some(attached) => OptionValue::Attached(attached),
        };
        (flag == 'c', value)
    }

    fn read_long<'a>(&self, arg: &'a str) -> (bool, OptionValue<'a>) {
        let is_one_of = |names: &[&str]| names.iter().any(|name| is_long_option(arg, name));
        let is_command = is_one_of(self.command_names);
        if !is_command && !is_one_of(self.long_values) {
            return (false, OptionValue::None);
        }

        let value = match arg.split_once('=') {
            Some((_, attached)) => OptionValue::Attached(attached),
            None => OptionValue::Next,
        };
        (is_command, value)
    }

    /// Split the arguments at `--`, and find the commands and the first operand before it. The
    /// options can also stand behind an operand.
    fn split<'a>(&self, args: &'a [String]) -> CommandArgs<'a> {
        let mut found = CommandArgs::default();
        let mut idx = 0usize;
        while let Some(arg) = args.get(idx) {
            idx = idx.saturating_add(1);
            if arg == "--" {
                found.after_dashes = args.get(idx..).unwrap_or_default();
                break;
            }
            // For `su`, a `-` alone asks for a login shell.
            if arg == "-" {
                continue;
            }
            if !arg.starts_with('-') {
                found.first_operand.get_or_insert(idx.saturating_sub(1));
                continue;
            }

            let (is_command, value) = self.read(arg);
            let value = match value {
                OptionValue::None => continue,
                OptionValue::Attached(value) => Some(value),
                OptionValue::Next => {
                    idx = idx.saturating_add(1);
                    args.get(idx.saturating_sub(1)).map(String::as_str)
                }
            };
            if is_command {
                found.commands.extend(value);
            }
        }
        found
    }
}

/// What [`CommandOptions::split`] found.
#[derive(Default)]
struct CommandArgs<'a> {
    /// The value of each `-c`. The program runs the last one.
    commands: Vec<&'a str>,
    /// Index of the first argument that is no option.
    first_operand: Option<usize>,
    after_dashes: &'a [String],
}

/// Find the commands passed to `su` or `runuser` via `-c`, combined short options such as `-lc`,
/// `--command`, or `--session-command`, even when a target username precedes the option or `--`
/// forwards shell arguments (for example `su -lc 'git push'`, `su me --command='git push'`, or
/// `su me -- -c 'git push'`).
pub(super) fn su_commands(args: &[String]) -> Vec<&str> {
    let CommandArgs {
        mut commands,
        first_operand,
        after_dashes,
    } = SU_OPTIONS.split(args);
    let mut forwarded = find_shell_c_payload(after_dashes);
    // Without a user before the `--`, the first word behind it is the user.
    if forwarded.is_none() && first_operand.is_none() {
        forwarded = after_dashes.get(1..).and_then(find_shell_c_payload);
    }
    if let Some(ShellCodeArg::Code(code)) = forwarded {
        commands.push(code);
    }
    commands
}

/// Find the commands passed to `script` via `-c`, behind `--`, or behind the name of the file as on
/// macOS (`script -q /dev/null git push`).
pub(super) fn script_commands(args: &[String]) -> Vec<String> {
    let CommandArgs {
        commands,
        first_operand,
        after_dashes,
    } = SCRIPT_OPTIONS.split(args);
    let after_file = first_operand
        .and_then(|file| args.get(file.saturating_add(1)..))
        .filter(|words| words.first().is_some_and(|word| !word.starts_with('-')))
        .unwrap_or_default();
    let word_commands = [after_file, after_dashes]
        .into_iter()
        .filter(|words| !words.is_empty())
        .map(|words| join_words(words.iter().map(String::as_str)));
    commands
        .into_iter()
        .map(str::to_owned)
        .chain(word_commands)
        .collect()
}

/// The command that `trap` stores. Behind `--`, it can begin with `-`.
pub(super) fn trap_command(args: &[String]) -> Option<&str> {
    match args {
        [dashes, code, ..] if dashes == "--" => Some(code),
        [code, ..] if !code.starts_with('-') => Some(code),
        _ => None,
    }
}

/// Write the words as a command line, with quotes where a word would not stay one, as in
/// `sh -c 'rm x'`. The first word can be a command line itself.
pub(super) fn join_words<'a>(words: impl Iterator<Item = &'a str>) -> String {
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

/// How an interpreter takes a program from its command line.
struct InlineCodeOptions {
    /// Interpreter and option, for the user.
    label: Cow<'static, str>,
    short_flags: &'static [char],
    long_flags: &'static [&'static str],
    value_taking_short_flags: &'static [char],
    value_taking_long_flags: &'static [&'static str],
}

impl InlineCodeOptions {
    fn of(bin: &str, system: HostSystem) -> Option<Self> {
        if is_python_bin(bin, system) {
            return Some(Self {
                label: format!("{bin} -c").into(),
                short_flags: &['c'],
                long_flags: &[],
                value_taking_short_flags: &['W', 'X', 'Q'],
                value_taking_long_flags: &["--check-hash-based-pycs"],
            });
        }
        Some(match without_version(bin) {
            "osascript" if system == HostSystem::Macos => Self {
                label: "osascript -e".into(),
                short_flags: &['e'],
                long_flags: &[],
                value_taking_short_flags: &['l', 's'],
                value_taking_long_flags: &[],
            },
            "perl" => Self {
                label: "perl -e".into(),
                short_flags: &['e', 'E'],
                long_flags: &[],
                value_taking_short_flags: &['I', 'M', 'm', 'x', 'C', 'd'],
                value_taking_long_flags: &[],
            },
            "node" | "nodejs" | "bun" => Self {
                label: format!("{bin} -e").into(),
                short_flags: &['e', 'p'],
                long_flags: &["--eval", "--print"],
                value_taking_short_flags: &['r', 'C'],
                value_taking_long_flags: &[
                    "--require",
                    "--import",
                    "--loader",
                    "--experimental-loader",
                    "--conditions",
                    "--env-file",
                    "--env-file-if-exists",
                    "--inspect",
                    "--inspect-brk",
                    "--max-old-space-size",
                    "--openssl-config",
                    "--redirect-warnings",
                    "--title",
                    "--v8-pool-size",
                    "--watch-path",
                    "--preload",
                    "--cwd",
                    "--config",
                ],
            },
            "ruby" => Self {
                label: format!("{bin} -e").into(),
                short_flags: &['e'],
                long_flags: &["--eval"],
                value_taking_short_flags: &['I', 'r', 'C', 'E', 'F', 'K'],
                value_taking_long_flags: &[
                    "--encoding",
                    "--external-encoding",
                    "--internal-encoding",
                ],
            },
            "lua" | "luajit" => Self {
                label: format!("{bin} -e").into(),
                short_flags: &['e'],
                long_flags: &[],
                value_taking_short_flags: &['l'],
                value_taking_long_flags: &[],
            },
            "php" => Self {
                label: "php -r".into(),
                short_flags: &['r', 'R', 'B', 'E'],
                long_flags: &[],
                value_taking_short_flags: &['c', 'd', 'z'],
                value_taking_long_flags: &["--define", "--php-ini"],
            },
            _ => return None,
        })
    }
}

/// The interpreter and the option, such as `perl -e`, if the arguments of `bin` contain a program
/// that can start others.
pub(super) fn find_inline_code(
    bin: &str,
    args: &[String],
    system: HostSystem,
) -> Option<Cow<'static, str>> {
    if bin == "deno" {
        return (args.first()? == "eval").then_some("deno eval".into());
    }
    if matches!(bin, "awk" | "gawk" | "mawk" | "nawk") {
        // Most programs of awk only print fields, but these parts of one run a shell.
        return args
            .iter()
            .any(|arg| {
                let compact: String = arg.split_whitespace().collect();
                ["system(", "|\"", "\"|", "|getline", "|&"]
                    .iter()
                    .any(|part| compact.contains(part))
            })
            .then(|| format!("{bin} system()").into());
    }
    let options = InlineCodeOptions::of(bin, system)?;
    has_short_or_long_exec_flag(
        args,
        options.short_flags,
        options.long_flags,
        options.value_taking_short_flags,
        options.value_taking_long_flags,
    )
    .then_some(options.label)
}

/// Whether `arg` is the long option `name`, which can be shortened and have a value after `=`.
pub(super) fn is_long_option(arg: &str, name: &str) -> bool {
    let arg = arg.split_once('=').map_or(arg, |(option, _)| option);
    arg.len() > 2 && name.starts_with(arg)
}

pub(super) fn short_flag_cluster(arg: &str) -> Option<&str> {
    arg.strip_prefix('-')
        .filter(|flags| !flags.starts_with('-'))
}

/// Whether one of the short options is `wanted`, alone or behind others as in `-fn`. The rest of
/// the argument or the next one is the value of an option in `value_flags`.
pub(super) fn has_short_flag(args: &[String], wanted: char, value_flags: &[char]) -> bool {
    let mut args = args.iter().take_while(|arg| *arg != "--");
    while let Some(arg) = args.next() {
        let Some(cluster) = short_flag_cluster(arg) else {
            continue;
        };
        let flags = cluster.split(value_flags).next().unwrap_or_default();
        if flags.contains(wanted) {
            return true;
        }
        if cluster.len() == flags.len() + 1 {
            args.next();
        }
    }
    false
}

/// Whether `-n` or `--dry-run` is among the options, and nothing takes it back. It can also be the
/// value of an option in `value_flags`, or of a long one for which `takes_value` is true.
pub(super) fn is_dry_run(
    args: &[String],
    value_flags: &[char],
    takes_value: impl Fn(&str) -> bool,
) -> bool {
    let mut args = args.iter().take_while(|arg| *arg != "--");
    let mut is_dry_run = false;
    while let Some(arg) = args.next() {
        if arg.starts_with("--") {
            if is_long_option(arg, "--no-dry-run") {
                return false;
            }

            is_dry_run |= is_long_option(arg, "--dry-run");
            if takes_value(arg) && !arg.contains('=') {
                args.next();
            }
            continue;
        }

        let Some(cluster) = short_flag_cluster(arg) else {
            continue;
        };
        let flags = cluster.split(value_flags).next().unwrap_or_default();
        is_dry_run |= flags.contains('n');
        if cluster.len() == flags.len() + 1 {
            args.next();
        }
    }
    is_dry_run
}

fn has_short_or_long_exec_flag(
    args: &[String],
    short_flags: &[char],
    long_flags: &[&str],
    value_taking_short_flags: &[char],
    value_taking_long_flags: &[&str],
) -> bool {
    let mut i = 0usize;
    while let Some(arg) = args.get(i) {
        if arg == "--" {
            break;
        }
        if !arg.starts_with('-') || arg == "-" {
            break;
        }
        if long_flags
            .iter()
            .any(|lf| arg == lf || arg.starts_with(&format!("{lf}=")))
        {
            return true;
        }
        if arg.starts_with("--") {
            let takes_next =
                !arg.contains('=') && value_taking_long_flags.iter().any(|vf| arg == vf);
            i += if takes_next { 2 } else { 1 };
            continue;
        }
        // Short flag cluster (e.g. `-W`, `-Wignore`, `-r`, `-uc`)
        let flag_chars: Vec<char> = arg.chars().skip(1).collect();
        let mut consumes_next = false;
        for (pos, flag) in flag_chars.iter().enumerate() {
            if short_flags.contains(flag) {
                return true;
            }
            if value_taking_short_flags.contains(flag) {
                // If this value-taking flag is the last char in the token (e.g. `-W ignore`),
                // the following argument belongs to this option rather than being a script file;
                // otherwise the remainder of this token is its attached value (e.g. `-Wignore`).
                if pos + 1 == flag_chars.len() {
                    consumes_next = true;
                }
                break;
            }
        }
        i += if consumes_next { 2 } else { 1 };
    }
    false
}
