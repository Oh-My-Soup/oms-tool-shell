//! Classifies command names and skips wrappers such as `sudo`, `env` and `timeout`.

use std::borrow::Cow;

use super::{
    destructive::path_parts,
    host_system::HostSystem,
    inline_code::{join_words, shell_reads_program_from_stdin},
    tokenizer::ShellToken,
};

pub(super) fn is_grouping_or_shell_prefix_keyword(tok: &str) -> bool {
    matches!(
        tok,
        "(" | ")"
            | "{"
            | "}"
            | "!"
            | "if"
            | "then"
            | "elif"
            | "else"
            | "fi"
            | "do"
            | "done"
            | "esac"
            | "while"
            | "until"
            | "coproc"
    )
}

/// Whether the word begins a group, a loop or a condition.
pub(super) fn begins_compound_command(word: &str) -> bool {
    matches!(
        word,
        "(" | "{" | "[[" | "case" | "for" | "if" | "select" | "until" | "while"
    )
}

/// Whether the first two words are a keyword and a name, and the commands follow behind them, as in
/// `function name {`, `coproc NAME if` and `for name do`.
pub(super) fn begins_with_named_group(words: &[String]) -> bool {
    let [keyword, _, next, ..] = words else {
        return false;
    };
    match keyword.as_str() {
        "function" | "coproc" => begins_compound_command(next),
        // Without `in`, the loop goes over the parameters.
        "for" | "select" => next == "do",
        _ => false,
    }
}

pub(super) fn is_variable_name(text: &str) -> bool {
    text.starts_with(|ch: char| ch.is_ascii_alphabetic() || ch == '_')
        && text
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '_')
}

/// Split `name=value`, `name+=value`, `name[index]=value`, or `name[index]+=value` into
/// `(name, eq_byte_offset, value)`, balancing `[` / `]` brackets so `=` inside nested subscripts
/// such as `a[a[0]=0]=1` does not split early.
pub(super) fn split_assignment_with_eq(token: &str) -> Option<(&str, usize, &str)> {
    let name_end = token
        .bytes()
        .take_while(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
        .count();
    let name = token.get(..name_end)?;
    if !is_variable_name(name) {
        return None;
    }
    let rest = token.get(name_end..)?;
    if let Some(value) = rest.strip_prefix('=') {
        return Some((name, name_end, value));
    }
    if let Some(value) = rest.strip_prefix("+=") {
        return Some((name, name_end.saturating_add(1), value));
    }
    if !rest.starts_with('[') {
        return None;
    }
    let after_bracket = subscript_end(rest)?;
    let tail = rest.get(after_bracket..).unwrap_or_default();
    let tail_offset = name_end.saturating_add(after_bracket);
    if let Some(value) = tail.strip_prefix('=') {
        return Some((name, tail_offset, value));
    }

    let value = tail.strip_prefix("+=")?;
    Some((name, tail_offset.saturating_add(1), value))
}

/// Byte offset behind the `]` that closes the `[` at the start of `text`.
fn subscript_end(text: &str) -> Option<usize> {
    let mut depth = 0usize;
    for (offset, ch) in text.char_indices() {
        match ch {
            '[' => depth = depth.saturating_add(1),
            ']' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some(offset.saturating_add(1));
                }
            }
            _ => {}
        }
    }
    None
}

/// The name and the value of `name=value`, `name+=value` or `name[index]=value`.
pub(super) fn split_assignment(token: &str) -> Option<(&str, &str)> {
    let (name, _, value) = split_assignment_with_eq(token)?;
    Some((name, value))
}

pub(super) fn is_env_assignment(token: &str) -> bool {
    split_assignment(token).is_some()
}

/// The name of an interpreter without its version, so that `bash5.2` is `bash`.
pub(super) fn without_version(bin: &str) -> &str {
    match bin.trim_end_matches(|ch: char| ch.is_ascii_digit() || matches!(ch, '.' | '-')) {
        "" => bin,
        name => name,
    }
}

pub(super) fn is_posix_shell(bin: &str) -> bool {
    matches!(
        without_version(bin),
        "sh" | "bash"
            | "zsh"
            | "dash"
            | "ash"
            | "ksh"
            | "lksh"
            | "mksh"
            | "oksh"
            | "pdksh"
            | "csh"
            | "tcsh"
            | "fish"
            | "posh"
            | "rbash"
            | "yash"
            | "osh"
            | "ysh"
            | "nu"
    )
}

/// Whether the shell has a syntax that this analyzer does not know. `pwsh` runs on every system.
pub(super) fn is_foreign_shell(bin: &str, system: HostSystem) -> bool {
    matches!(bin, "powershell" | "pwsh")
        || (system == HostSystem::Windows && matches!(bin, "cmd" | "wsl"))
}

pub(super) fn is_python_bin(bin: &str, system: HostSystem) -> bool {
    if bin == "python" || (system == HostSystem::Windows && matches!(bin, "py" | "pythonw")) {
        return true;
    }
    if let Some(rest) = bin.strip_prefix("python") {
        !rest.is_empty() && rest.chars().all(|ch| ch.is_ascii_digit() || ch == '.')
    } else {
        false
    }
}

pub(super) fn is_privilege_wrapper(bin: &str, system: HostSystem) -> bool {
    matches!(
        bin,
        "sudo" | "sudoedit" | "su" | "doas" | "pkexec" | "run0" | "runuser"
    ) || (system == HostSystem::Windows && matches!(bin, "runas" | "gsudo"))
}

pub(super) fn is_pipe_interpreter(bin: &str, system: HostSystem) -> bool {
    is_posix_shell(bin)
        || is_foreign_shell(bin, system)
        || is_python_bin(bin, system)
        || (system == HostSystem::Macos && bin == "osascript")
        || matches!(
            without_version(bin),
            "perl" | "ruby" | "node" | "nodejs" | "bun" | "php" | "lua" | "luajit"
        )
}

/// Find the shell or script interpreter that a pipeline stage starts, behind grouping tokens, shell
/// keywords and launchers such as `sudo` and `env`. Returns its name and its arguments.
pub(super) fn find_interpreter(
    tokens: &[ShellToken],
    system: HostSystem,
) -> Option<(String, Vec<String>)> {
    let words: Vec<String> = tokens.iter().map(|token| token.text.clone()).collect();
    let mut idx = 0usize;
    while let Some((word, args)) = words.get(idx..).and_then(<[String]>::split_first) {
        if words.get(idx..).is_some_and(begins_with_named_group) {
            idx += 2;
            continue;
        }
        if is_env_assignment(word) || is_grouping_or_shell_prefix_keyword(word) {
            idx += 1;
            continue;
        }
        let bin = system.program_name(word);
        // `. /dev/stdin` runs what the pipe delivers.
        let sources_stdin = matches!(bin.as_ref(), "." | "source") && sources_stdin(args);
        if sources_stdin || is_pipe_interpreter(&bin, system) {
            return Some((bin.into_owned(), args.to_vec()));
        }
        // The program that `xargs` starts gets its input as arguments.
        if matches!(bin.as_ref(), "parallel" | "xargs") {
            return None;
        }
        idx = skip_launcher_prefix(&bin, &words, idx)?;
    }
    None
}

/// The program that the words start, behind assignments, keywords and launchers.
pub(super) fn find_program(words: &[String], system: HostSystem) -> Option<Cow<'_, str>> {
    let mut idx = 0usize;
    loop {
        let word = words.get(idx)?;
        if is_env_assignment(word) || is_grouping_or_shell_prefix_keyword(word) {
            idx += 1;
            continue;
        }
        let bin = system.program_name(word);
        match skip_launcher_prefix(&bin, words, idx) {
            Some(next_idx) => idx = next_idx,
            None => return Some(bin),
        }
    }
}

/// Whether `path` names the standard input of the process. A here-document can also be another
/// descriptor, as in `bash /dev/fd/3 3<<EOF`.
pub(super) fn is_stdin_path(path: &str) -> bool {
    matches!(
        path_parts(path).as_slice(),
        ["", "dev", "stdin"]
            | ["", "dev", "fd", _]
            | ["", "proc", _, "fd", _]
            | ["", "proc", _, "task", _, "fd", _]
    )
}

/// Whether `.` or `source` with these arguments reads the standard input.
pub(super) fn sources_stdin(args: &[String]) -> bool {
    args.iter()
        .find(|arg| *arg != "--")
        .is_some_and(|file| is_stdin_path(file))
}

/// Whether an interpreter with these arguments reads its program from the standard input.
pub(super) fn reads_program_from_stdin(bin: &str, args: &[String]) -> bool {
    if matches!(bin, "." | "source") {
        return sources_stdin(args);
    }
    if is_posix_shell(bin) {
        return shell_reads_program_from_stdin(args);
    }
    let mut idx = 0usize;
    while let Some(arg) = args.get(idx) {
        if arg == "--" {
            idx = idx.saturating_add(1);
            break;
        }
        if !arg.starts_with('-') || arg == "-" {
            break;
        }
        idx = idx.saturating_add(1);
    }
    match args.get(idx).map(String::as_str) {
        None | Some("-") => true,
        Some(path) => is_stdin_path(path),
    }
}

/// Options of a program that starts another one.
#[derive(Clone, Copy)]
struct LauncherOptions {
    /// Short options that take a value.
    short_values: &'static str,
    /// Long options that take a value.
    long_values: &'static [&'static str],
    /// Arguments between the options and the program, such as the time of `timeout`.
    operands: usize,
}

impl LauncherOptions {
    const fn new(
        short_values: &'static str,
        long_values: &'static [&'static str],
        operands: usize,
    ) -> Self {
        Self {
            short_values,
            long_values,
            operands,
        }
    }

    fn of(bin: &str) -> Option<Self> {
        Some(match bin {
            "sudo" | "sudoedit" | "doas" | "su" | "pkexec" | "runuser" | "gsudo" => Self::new(
                "aCcDgGhpRrTtUuw",
                &[
                    "--auth-type",
                    "--chdir",
                    "--chroot",
                    "--close-from",
                    "--command",
                    "--command-timeout",
                    "--group",
                    "--host",
                    "--other-user",
                    "--prompt",
                    "--role",
                    "--type",
                    "--user",
                ],
                0,
            ),
            "run0" => Self::new(
                "Dgu",
                &[
                    "--background",
                    "--chdir",
                    "--description",
                    "--group",
                    "--machine",
                    "--nice",
                    "--property",
                    "--setenv",
                    "--slice",
                    "--unit",
                    "--user",
                ],
                0,
            ),
            "env" => Self::new(
                "aCPSu",
                &["--argv0", "--chdir", "--split-string", "--unset"],
                0,
            ),
            "timeout" | "gtimeout" => Self::new("ks", &["--kill-after", "--signal"], 1),
            "nice" => Self::new("n", &["--adjustment"], 0),
            "ionice" => Self::new("cnPpu", &["--class", "--classdata"], 0),
            "chrt" => Self::new(
                "DPpT",
                &["--sched-deadline", "--sched-period", "--sched-runtime"],
                1,
            ),
            "taskset" => Self::new("", &[], 1),
            "stdbuf" => Self::new("eio", &["--error", "--input", "--output"], 0),
            "time" => Self::new("fo", &["--format", "--output"], 0),
            "exec" => Self::new("a", &[], 0),
            "nohup" | "setsid" | "command" | "builtin" | "noglob" | "nocorrect" | "busybox"
            | "toybox" | "winpty" => Self::new("", &[], 0),
            "caffeinate" => Self::new("tw", &[], 0),
            "fakeroot" => Self::new("bfils", &["--faked", "--fd-base", "--lib"], 0),
            "setpriv" => Self::new(
                "",
                &[
                    "--ambient-caps",
                    "--apparmor-profile",
                    "--bounding-set",
                    "--egid",
                    "--euid",
                    "--groups",
                    "--inh-caps",
                    "--landlock-access",
                    "--landlock-rule",
                    "--pdeathsig",
                    "--ptracer",
                    "--regid",
                    "--reuid",
                    "--rgid",
                    "--ruid",
                    "--seccomp-filter",
                    "--securebits",
                    "--selinux-label",
                ],
                0,
            ),
            "systemd-run" => Self::new(
                "CEHMpu",
                &[
                    "--background",
                    "--capsule",
                    "--description",
                    "--expand-environment",
                    "--gid",
                    "--host",
                    "--job-mode",
                    "--json",
                    "--machine",
                    "--nice",
                    "--on-active",
                    "--on-boot",
                    "--on-calendar",
                    "--on-startup",
                    "--on-unit-active",
                    "--on-unit-inactive",
                    "--output",
                    "--path-property",
                    "--property",
                    "--root-directory",
                    "--service-type",
                    "--setenv",
                    "--slice",
                    "--socket-property",
                    "--timer-property",
                    "--uid",
                    "--unit",
                    "--working-directory",
                ],
                0,
            ),
            "chroot" => Self::new("", &["--groups", "--userspec"], 1),
            "unshare" => Self::new(
                "GRSw",
                &[
                    "--boottime",
                    "--map-group",
                    "--map-groups",
                    "--map-user",
                    "--map-users",
                    "--monotonic",
                    "--propagation",
                    "--root",
                    "--setgid",
                    "--setgroups",
                    "--setuid",
                    "--wd",
                ],
                0,
            ),
            "flock" => Self::new("Ew", &["--conflict-exit-code", "--timeout", "--wait"], 1),
            "strace" => Self::new(
                "abEeIOoPpSsUuX",
                &[
                    "--attach",
                    "--columns",
                    "--env",
                    "--interruptible",
                    "--output",
                    "--string-limit",
                    "--trace",
                    "--trace-path",
                    "--user",
                ],
                0,
            ),
            "ltrace" => Self::new(
                "aADeFlnopsuwx",
                &["--align", "--config", "--indent", "--library", "--output"],
                0,
            ),
            "watch" => Self::new("nq", &["--equexit", "--interval"], 0),
            "xargs" => Self::new(
                "adEILnPRSs",
                &[
                    "--arg-file",
                    "--delimiter",
                    "--max-args",
                    "--max-chars",
                    "--max-procs",
                    "--process-slot-var",
                ],
                0,
            ),
            // Without `--tagstring`, because `--tag` is no short form of it.
            "parallel" => Self::new(
                "aCdEIjLNnPSs",
                &[
                    "--arg-file",
                    "--basefile",
                    "--block",
                    "--colsep",
                    "--delay",
                    "--delimiter",
                    "--env",
                    "--halt",
                    "--header",
                    "--joblog",
                    "--jobs",
                    "--load",
                    "--max-args",
                    "--max-chars",
                    "--max-procs",
                    "--memfree",
                    "--nice",
                    "--results",
                    "--retries",
                    "--return",
                    "--sshlogin",
                    "--sshloginfile",
                    "--timeout",
                    "--tmpdir",
                    "--transferfile",
                    "--workdir",
                ],
                0,
            ),
            "ssh" => Self::new("BbcDEeFIiJLlmOoPpQRSWw", &[], 1),
            _ => return None,
        })
    }

    /// Whether the value of `option` is the next argument. A long option can be shortened, and
    /// short options can share one argument.
    fn takes_next(self, option: &str) -> bool {
        if option.starts_with("--") {
            return self.long_values.iter().any(|name| name.starts_with(option));
        }
        let mut letters = option.chars().skip(1);
        letters.any(|letter| self.short_values.contains(letter)) && letters.next().is_none()
    }

    /// Index of the first argument that is no option, from `idx` on.
    fn skip(self, tokens: &[String], mut idx: usize) -> usize {
        while let Some(arg) = tokens.get(idx).filter(|arg| arg.starts_with('-')) {
            idx += 1;
            if arg == "--" {
                break;
            }
            idx += usize::from(self.takes_next(arg));
        }
        idx
    }
}

/// Advance past a known launcher/privilege wrapper and its flags to the wrapped command index.
pub(super) fn skip_launcher_prefix(
    bin: &str,
    tokens: &[String],
    start_idx: usize,
) -> Option<usize> {
    let options = LauncherOptions::of(bin)?;
    let mut idx = options.skip(tokens, start_idx + 1) + options.operands;
    if bin == "env" {
        // It takes every word with a `=` for a variable, also `a-b=1`.
        let words = tokens.iter().skip(idx);
        idx += words.take_while(|word| word.contains('=')).count();
    }
    (idx < tokens.len()).then_some(idx)
}

/// The command line of `env -S 'command'`, with the arguments that follow it. Each of those stays
/// one word.
pub(super) fn env_split_string(args: &[String]) -> Option<String> {
    let options = LauncherOptions::of("env")?;
    let is_long_name = |name: &str| name.len() > 2 && "--split-string".starts_with(name);
    let mut idx = 0usize;
    while let Some(arg) = args.get(idx).filter(|arg| arg.starts_with('-')) {
        idx += 1;
        let attached = match arg.split_once('=') {
            Some((name, value)) if is_long_name(name) => Some(value),
            _ if is_long_name(arg) => Some(""),
            _ if arg.starts_with("--") => None,
            // `-iS` has the option, but in `-uS` the letter is the value of `-u`.
            _ => arg
                .split_once('S')
                .filter(|(before, _)| !before.contains(['a', 'C', 'P', 'u']))
                .map(|(_, attached)| attached),
        };
        if let Some(attached) = attached {
            let mut rest = args.iter().skip(idx).map(String::as_str);
            let code = if attached.is_empty() {
                rest.next()?
            } else {
                attached
            };
            // `env` reads `\_` as a space.
            let code = code.replace("\\_", " ");
            return Some(join_words([code.as_str()].into_iter().chain(rest)));
        }
        idx += usize::from(options.takes_next(arg));
    }
    None
}
