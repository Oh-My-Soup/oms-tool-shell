//! Finds inline code passed to a shell or script interpreter, as in `sh -c` and `perl -e`.

use std::borrow::Cow;

use super::{
    host_system::HostSystem,
    launcher::{is_python_bin, without_version},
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
            has_flag |= short_flag_cluster(arg).is_some_and(|flags| flags.contains('c'));
            arg.get(1..)
                .map_or(0, |flags| flags.matches(['o', 'O']).count())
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
/// `-`, `/dev/stdin`, `/dev/fd/0`, and `/proc/self/fd/0`.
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
            if let Some(flags) = short_flag_cluster(arg) {
                if flags.contains('c') {
                    return false;
                }
                has_s |= flags.contains('s');
            }
            arg.get(1..)
                .map_or(0, |flags| flags.matches(['o', 'O']).count())
        };
        idx = idx.saturating_add(skip_values);
    }
    if has_s {
        return true;
    }
    matches!(
        args.get(idx).map(String::as_str),
        None | Some("-" | "/dev/stdin" | "/dev/fd/0" | "/proc/self/fd/0")
    )
}

/// Find the command payload passed to `su` or `runuser` via `-c`, combined short options such as
/// `-lc`, `--command`, or `--session-command`, even when a target username precedes the option or
/// `--` forwards shell arguments (for example `su -lc 'git push'`, `su me --command='git push'`,
/// or `su me -- -c 'git push'`).
pub(super) fn find_su_command_payload(args: &[String]) -> Option<&str> {
    const SHORT_VALUE_FLAGS: &[char] = &['s', 'g', 'G', 'w', 'u', 'C', 't'];
    const LONG_VALUE_FLAGS: &[&str] = &[
        "--shell",
        "--group",
        "--supp-group",
        "--whitelist-environment",
        "--user",
    ];
    let mut idx = 0usize;
    let mut seen_user = false;
    while let Some(arg) = args.get(idx) {
        idx = idx.saturating_add(1);
        if arg == "--" {
            if let Some(rest) = args.get(idx..) {
                if let Some(ShellCodeArg::Code(code)) = find_shell_c_payload(rest) {
                    return Some(code);
                }
                if !seen_user {
                    if let Some(ShellCodeArg::Code(code)) =
                        rest.get(1..).and_then(find_shell_c_payload)
                    {
                        return Some(code);
                    }
                }
            }
            break;
        }
        if arg == "-" || !arg.starts_with('-') {
            // Positional username or standalone login `-`; GNU su/runuser still parse options
            // appearing after the username until `--`.
            if arg != "-" {
                seen_user = true;
            }
            continue;
        }
        if arg.starts_with("--") {
            let (opt_name, attached) = match arg.split_once('=') {
                Some((name, val)) => (name, Some(val)),
                None => (arg.as_str(), None),
            };
            if is_long_option(opt_name, "--command")
                || (opt_name.len() >= 4 && is_long_option(opt_name, "--session-command"))
            {
                return attached.or_else(|| args.get(idx).map(String::as_str));
            }
            if attached.is_none()
                && LONG_VALUE_FLAGS
                    .iter()
                    .any(|name| is_long_option(opt_name, name))
            {
                idx = idx.saturating_add(1);
            }
            continue;
        }
        let cluster = arg.get(1..).unwrap_or_default();
        for (byte_pos, flag) in cluster.char_indices() {
            if flag == 'c' {
                let after_c = byte_pos.saturating_add(flag.len_utf8());
                let attached = cluster.get(after_c..).unwrap_or_default();
                if !attached.is_empty() {
                    return Some(attached);
                }
                return args.get(idx).map(String::as_str);
            }
            if SHORT_VALUE_FLAGS.contains(&flag) {
                let after_flag = byte_pos.saturating_add(flag.len_utf8());
                if after_flag == cluster.len() {
                    idx = idx.saturating_add(1);
                }
                break;
            }
        }
    }
    None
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
